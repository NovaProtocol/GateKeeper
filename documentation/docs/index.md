# GateKeeper

GateKeeper is a FastAPI gateway that protects every web app on one apex domain behind a signed access-code cookie. It is the only gate in front of the apps: each app keeps its own domain and code and holds no GateKeeper secrets.

**Stack:** Python 3.14, FastAPI and Granian, SQLAlchemy 2 async, MySQL 8.4 or SQLite, Caddy 2, PyJWT, Docker Compose.

## Services

| Service | Container | Port | Purpose | Network |
|---------|-----------|------|---------|---------|
| Caddy | `gatekeeper_caddy` | `127.0.0.1:7000` | Wildcard ingress and GateKeeper gate | `default`, `gatekeeper`, `cloudflared-tunnel` |
| Auth Gateway | `gatekeeper_auth` | `8001` | GateKeeper gate, wildcard proxy and public `/api/*` proxy on manage hosts | `default`, `net-api`, `gatekeeper` |
| API | `gatekeeper_api` | `8002` | Database owner, CRUD and API key auth on every `/api/*` route | `net-api`, `net-data`, `gatekeeper` |
| Management | `gatekeeper_management` | `8003` | Admin UI (Jinja and CSRF) | `default`, `net-api` |
| MySQL | `gatekeeper_db` | `3306` | Primary store | `net-data` |

The `shared/` package holds `config.py` (pydantic-settings), `jwt.py` (PyJWT HS256, `iss=gatekeeper`, `aud=projectnova.download`, visitor `exp` from `session_lifetime_hours`, `manage_session` 8 hours), `models.py` (ORM tables), `settings_spec.py` (settings keys, accepted values and fallback direction), `security.py` (PBKDF2, API key derivation from `MANAGE_PASSWORD`, host and path match), `pages.py` (custom-page patterns), `gate.py` (rule dispatch shared by both gate paths), `rule_defaults.py` (catch-all backfill), `backup.py` (signed configuration export), `error_pages.py` (HTML errors), `csp.py` (security headers) and `middleware.py` (request id and cache policy). `shared/db.py` is imported only by the API service.

```mermaid
graph TB
 TUN["Cloudflare Tunnel or browser"] --> CADDY["Caddy :7000<br/>wildcard ingress"]
 CADDY --> AUTH["Auth Gateway :8001<br/>gate and proxy"]
 CADDY --> MGMT["Management :8003<br/>Jinja UI"]
 AUTH --> COOKIE["gatekeeper_token<br/>PyJWT HS256<br/>HttpOnly Lax Secure .apex"]
 AUTH --> API["API :8002<br/>database and CRUD"]
 MGMT --> API
 AUTH -.-> MGMT
 API --> DB[("MySQL 8.4 or SQLite<br/>gatekeeper_data + mysql_data")]
```

```
Request -> Caddy -> Auth Gateway
 0. /api/* on a manage host -> gatekeeper_api:8002 (API key auth, before maintenance/gate)
 1. /api/authz/forward-auth: maintenance_mode on -> 503 (manage hosts exempt)
 2. valid gatekeeper_token -> 200, then proxy to the matched route
 3. valid ?access_code= -> 302 and Set-Cookie on the apex
 4. valid custom_password -> 200 for that rule
 5. rule action none with a matching custom page -> the page body
 6. no rule matched in a matching group -> 302 to login
 7. no group matched the host -> unmatched_action (default 302)
```

## Documentation

- [Getting Started](getting-started.md): environment variables, startup and first login.
- [Architecture](architecture.md): services, database tables, caching and security headers.
- [Auth Flow](auth-flow.md): rule dispatch, maintenance mode, cookies and redirects.
- [Cookie Contract](cookie-contract.md): cookie names, payloads and lifetimes.
- [Management UI](manage-panel.md): panel pages, actions and settings.
- [Caddy Integration](caddy-integration.md): wildcard ingress and per-app routing.
- [Docker](docker.md): images, compose and health checks.
- [Routes](routes.md): host and path routing and route probes.
- [Rules & Rule Groups](rules.md): groups, actions, ordering and shadowing.
- [Custom Pages](custom-pages.md): owner-authored responses served by the gateway.
- [Logs & Audit](logs.md): audit rows, visitor country, map, retention and settings.
- [Backup & Restore](backup.md): signed configuration export and restore.

Documentation is built with MkDocs Material and published to GitHub Pages by the docs workflow. The app deployment hosts only the gateway services.
