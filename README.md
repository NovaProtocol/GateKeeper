# GateKeeper

<div align="center">

![GateKeeper](https://github.projectnova.download/public/project/gatekeeper.svg)

</div>

One login for a family of self-hosted web apps.

GateKeeper sits in front of every app I run and answers one question before a request is allowed
through: has this visitor already proven who they are?

A signed cookie on the shared domain is the credential. A visitor without one is sent to a login
page instead of the app they asked for. One access code gets into every app behind the gate, and
the session ends when the cookie is closed or expires.

Design language: flat, per-app Tailwind plus the shared `flat/dark` kit from the CDN.

## What it does

Every app keeps its own domain and its own code, and none of them implement login themselves. The
gate tells them who the visitor is and they act on that, so putting a new app behind the gate is a
routing change.

Access codes are created in the panel, labelled with who they were given to, and revoked with one
click. Revoking signs that visitor out of everything on their next request.

A backup code means a lost admin password cannot lock the owner out of their own panel.

Rules match per path, so one app can be public at `/robots.txt` and private everywhere else, and a
status endpoint can stay open for a monitoring service.

Maintenance mode puts a themed notice on every gated site while the panel stays reachable.

Custom pages serve small static responses, such as a `robots.txt` or a domain verification file,
from the panel. They are the one thing served without authentication, and only where the rule
allows it.

The visitor map groups recent traffic by country and by address.

## Running it

```bash
# env comes from the shell, there is no .env file (see .env.example for the list)
export DEPLOYMENT_TYPE=debug SECRET_KEY=<32+ chars> MANAGE_PASSWORD=<password>
docker compose up -d
```

The login page is at `/`, and the admin panel lives at `/manage/login`.

## Documentation

The stack serves the docs at `/documentation/`; the sources are in
[`documentation/docs`](documentation/docs). It covers the rule model and how a request is resolved,
the session and cookie contract, audit retention, and the panel page by page.

## License

All rights reserved. See [LICENSE](LICENSE).
