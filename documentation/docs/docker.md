# Docker

## Images

The app images use `python:3.14-slim`, `PYTHONDONTWRITEBYTECODE=1`, `pip --no-cache-dir` and a non-root `appuser` (UID 10001).

| Service | Dockerfile | Command |
|---------|------------|---------|
| auth-gateway | `auth-gateway/Dockerfile` | `granian --interface asgi --host 0.0.0.0 --port 8001` |
| api | `api/Dockerfile` | `granian --interface asgi --host 0.0.0.0 --port 8002` |
| management | `management/Dockerfile` | `granian --interface asgi --host 0.0.0.0 --port 8003` |
| caddy | `caddy/Dockerfile` | `caddy:2-alpine` |
| mysql-db | `mysql:8.4` | MySQL server |

## Compose

```yaml
name: gatekeeper
services:
  caddy: { build: ./caddy, ports: ["127.0.0.1:7000:7000"] }
  auth-gateway: { build: auth-gateway/Dockerfile, expose: [8001] }
  api: { build: api/Dockerfile, expose: [8002] }
  management: { build: management/Dockerfile, expose: [8003] }
  mysql-db: { image: mysql:8.4 }
volumes: [gatekeeper_data, mysql_data]
networks: [default, net-api (internal), net-data (internal), gatekeeper, cloudflared-tunnel (external)]
```

Every service except Caddy listens only on an internal network. Caddy is the only published port and binds it to loopback: `127.0.0.1:7000:7000`.

Healthchecks use `python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:<port>/health', timeout=5)"` on the service port. The MySQL container uses `mysqladmin ping`.

## Build and run

```bash
docker compose build
docker compose up -d
```

Documentation is not a service in this stack. Its MkDocs sources live in `documentation/` and GitHub Actions publishes them to GitHub Pages.
