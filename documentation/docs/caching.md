# Caching

GateKeeper sits in front of every project, so it decides what a shared cache may store. The policy is implemented in code, not in Cloudflare and not in the Caddyfile.

## The invariant

A response may be `public`-cacheable only when the path is ungated (the gate resolved `action == "none"`) and the upstream chose that header itself. A path the owner configured as `none` is meant to be published. A path the gate decided belongs to one visitor, whatever header the upstream sent.

## Where the policy lives

| Layer | File | Role |
|-------|------|------|
| Shared middleware | `shared/middleware.py` | precedence rule, control-plane rule and `enforce_private_cache_control` |
| Gateway | `auth-gateway/app.py` | applies the helper to every response the gate produced and to proxied responses it decided |
| Management UI | `management/app.py` | uses `shared/middleware.py` like the other services |

`CacheControlMiddleware` runs on every service. Caching is a production behaviour: the `is_debug` flag from `DEPLOYMENT_TYPE` decides whether anything is cached at all, not only which lifespan is filled in.

## Precedence

`CacheControlMiddleware.dispatch` decides in this order:

1. **Control-plane paths are forced.** `/api/`, `/manage`, `/login`, `/logout` and `/api/authz/` get `private, no-store` in both modes, whatever the upstream sent. The public `/api/*` proxy on manage hosts follows the same `/api/` rule.
2. **Debug caches nothing.** With `DEPLOYMENT_TYPE=debug`, a response without `private` or `no-store` is replaced with `no-store`. A response that already forbids storage is kept verbatim.
3. **Production keeps an existing header.** If the response carries `Cache-Control`, it is left unchanged.
4. **Production fills a gap.** Only a response without `Cache-Control` gets the path class's lifespan.

Step 3 is safe only because of the safety net below. On its own, keeping the upstream header would let a gated upstream publish a public page.

## Path classes

The constants are at the top of `shared/middleware.py`. They are not environment variables.

| Class | Paths | Debug | Production |
|-------|-------|-------|------------|
| Control plane | `/api/`, `/manage`, `/login`, `/logout`, `/api/authz/` | `private, no-store` | `private, no-store` |
| Static | `/static/` | `no-store` | `public, max-age=86400` |
| Health | `/health` | `no-store` | `public, max-age=3600` |
| Everything else | any other path | `no-store` | `private, max-age=60` |

The control-plane prefix wins over the health list, so `/api/health` is `private, no-store`. `_MISC_PATHS` holds `/health` alone. `_HTML_MAX_AGE` is 60 seconds because gateway HTML is a verdict about one visitor, produced per request.

## The safety net

`enforce_private_cache_control(response)` replaces `Cache-Control` with `private, no-store` unless the value already says `private` or `no-store`. A bare `max-age=300` is replaced too, because without `private` or `no-store` it is shared-cacheable.

It is called on:

- every response the gate produced: login redirects, `action == "none"` custom-page bytes, the rate-limit `429`, and every body from `_error_response` (`403`, `404`, `502`, `503`, `504`).
- the maintenance `503`, in both its HTML and JSON shapes.
- a proxied response when the gate decided the request, meaning any resolved action other than `none`.

### The `none` exception

A response is left alone when the gate resolved `action == "none"` and the upstream set the header. A public badge path is the example: the project's rule group marks `/public/*` as `none`, the app sends `public, max-age=300` with a strong `ETag`, and shared caches can store it. A `none` rule states that the path is public, so the gate passes the upstream header through.

## Origin policy and edge lifetime

The origin sets the validator and the policy. A shared cache between this stack and a browser may substitute its own client-facing lifetime:

- the origin owns the `Cache-Control` value and the `ETag`;
- the edge owns the `max-age` a browser sees.

A response marked `private` or `no-store` is not stored by the edge. A `public` response is stored, and the edge answers with its own `max-age` while its copy is fresh. The origin's validator survives the hop, so the edge can revalidate with `If-None-Match` and receive `304` or a new `200`.

Editing a constant in `shared/middleware.py` does not retune a copy already stored at the edge. The constant governs what the origin allows to be stored and what a client is told when nothing stores the response. The `ETag` bounds staleness in practice.

`max-age` is a permission, not a promise. The client-facing number is set by whichever cache stored the response.

## Verifying a change

Read the header on the running stack:

```bash
docker compose exec caddy wget -qS -O /dev/null \
  --header="Host: github.example.test" \
  http://127.0.0.1:7000/public/name.svg
```

A public badge path should show `public, max-age=300` and the upstream `ETag`. A gated path, an error page or anything under `/manage` should show a value that contains neither `public` nor a bare `max-age`.

Cloudflare keys on the URL alone. When a response behaves unexpectedly, check `cf-cache-status`: `BYPASS` and `DYNAMIC` mean Cloudflare stored nothing, and `HIT` on a gated path is the failure this policy prevents.
