# Caddy Integration

## Wildcard gateway

`caddy:7000` is the wildcard ingress for gated hosts. The Caddyfile has two handles:

```caddy
:7000 {
  handle /health {
    respond `{"status":"ok"}` 200
  }

  handle {
    reverse_proxy gatekeeper_auth:8001
  }
}
```

`gatekeeper_auth:8001` looks up the `Route` row with the longest matching `path` for the request host, resolves the host's `RuleGroup` and `Rule` through the API cache (`CACHE_TTL=5s` over `net-api`), and then proxies or redirects. Gated apps join the GateKeeper-owned `gatekeeper` network. All database work goes through `api:8002` on `net-data`.

On the manage hosts (`gatekeeper`, `gatekeeper.projectnova.download`, the apex, `localhost`, `127.0.0.1`), `/api/*` is proxied to `gatekeeper_api:8002` before maintenance and rule dispatch, forwarding auth headers, and `/api/authz/forward-auth` stays gateway internal. The API enforces its key on every `/api/*` route and method; `/api` is part of the control-plane reserve so custom pages cannot shadow it.

GateKeeper does not serve documentation from this stack. The docs are built and hosted on GitHub Pages. `tests/test_caddy_routing.py` checks that the Caddyfile has only the health handle and the catch-all proxy.

## Per-app Caddy (legacy)

Apps with their own Caddy historically joined `gatekeeper` and gated per handle:

```caddy
example.test {
  reverse_proxy app:8080
}
```

The wildcard route through `gatekeeper_auth:8001` is the current gate. New apps join `gatekeeper` and need no per-project gate of their own or a `cloudflared-tunnel` of their own. Only Caddy joins those networks; the app stays on `default`. Proxy to `container_name:port`, not `app:port` (shared DNS collision causes 502s). Published ports bind loopback.

## Public and gated paths

A legacy per-app Caddy can leave a path open to the upstream:

```caddy
:7050 {
  handle /health { reverse_proxy app:8080 }
  handle /webhook/* { reverse_proxy app:8080 }
  handle { reverse_proxy app:8080 }
}
```

GateKeeper itself is not gated, because a self-loop would block `/`. Other hosts are gated by their rule groups. See [Rules](rules.md) for path matching and ordering.

## Magic links

A link such as `https://app.example.test/page?access_code=<code>` sets `gatekeeper_token` on the apex domain and returns a `302` to the same URL with the query parameter removed. The app needs no code of its own.
