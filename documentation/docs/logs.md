# Logs & Audit

## Audit Logs

Every `/api/*` route and method requires `X-API-Key`, the standard base64 of the UTF-8 `MANAGE_PASSWORD` (or `Authorization: Bearer <key>` or the legacy `X-Internal-Api-Key` carrying the same value). An empty `MANAGE_PASSWORD` fails closed; `/health` stays public.

```bash
GET /api/logs?host=&ip=&action=&endpoint=&from=&to=&page=&per_page=&code= # ?endpoint=host/path glob, ?code= label/code masked
GET /api/logs/top?limit=&host=&path=
GET /api/logs/geo?mode=views|visitors|gated|blocked&host=&from=&to= # per-country totals, ready to plot
GET /api/logs/export?format=csv
GET /api/logs/by-ip?limit=50 # grouped by ip → {calls, recent[5], codes}
DELETE /api/logs/clear # X-API-Key
POST /api/logs/prune?days= # X-API-Key, days 7..3650, defaults to the stored setting
POST /api/logs # internal ingest, auth-gateway BackgroundTasks X-API-Key
POST /api/auth/check-rate-limit {ip} # X-API-Key → {allowed,count,limit}
GET|PUT /api/settings[/{key}] # settings table, both need X-API-Key
```

- Host/path filters use `LIKE%` glob; `code` matches `code_label/code_value/attempted_code`.
- `X-Total-Count` header for pagination; `/manage/logs` does infinite scroll (`IntersectionObserver` → `GET /manage/logs?format=json&page=N` → `X-Total-Count`).
- `GET /manage/audit` is the viewer page: where visitors came from (map and country table), then `GET /api/logs/by-ip` grouped by the visitor IP with recent pages and access codes per IP. It was `/manage/monitoring` until the Audit category was named for what the page actually is; that address still answers with a `302` to the new one.
- `GET /manage/settings` is DB-backed and now carries five sections of settings plus a read-only environment panel; `POST /manage/settings` validates every field against `shared/settings_spec.py` with `csrf_token` + `same_origin` and issues one `PUT /api/settings/{key}` per changed field. See [Management UI](manage-panel.md) for the page and [Auth Flow](auth-flow.md) for what the gateway keys do.

## Visitor country

`audit_logs.country` holds a two-letter country code, and nothing finer. It is read from `CF-IPCountry`, the header Cloudflare stamps at the edge the same way it stamps `CF-Connecting-IP`, in `shared/geo.py:get_country`. The stored value is header-only: no visitor address leaves this stack to be identified, there is no city, and no coordinate is ever derived from a visitor's own address. Storing a country is coarse enough to be defensible in an audit trail; storing where exactly someone was would not be.

An address can also be looked up, but only through a queue and only when it needs it. `shared/ipapi.py` asks [freeipapi](https://freeipapi.com) what an address is - country, city, coordinates, the network it belongs to, whether it looks like a proxy - and stores the whole response in `ip_geo`. Seeing a new address never spends a request: it adds a row with no data, and the worker in `api` drains those rows in the background at the provider's own published pace (60 a minute **and** 10 in ten seconds). Data is only looked up again once it is older than three days, and even an idle worker will not touch anything younger than a day. An operator can jump the queue for one address with **Refresh lookup** on its page; the row keeps its answer and its age while it waits at the front.

Alongside the outcome of each request, the audit row carries what the request itself did: the user agent, the language preferences, the client hints the browser volunteers, Cloudflare's ray id for it, and the query string the path alone would have lost. All nullable - a gateway that predates them sends nothing and the API stores that as a `NULL` rather than refusing the row.

None of that changes what is recorded. `audit_logs.country` keeps what `CF-IPCountry` said; the lookup is kept beside it and the pages show both. Where they disagree the lookup is the one to act on, and that ranking lives in exactly one place: `shared.ipapi.decide_country`.

The reader is deliberately strict about what it will accept, because a stored value is a claim about a real country:

| Header value | Stored | Why |
|---|---|---|
| `PH` | `PH` | two uppercase letters is the only shape Cloudflare sends |
| `ph` | `NULL` | lowercase did not come from Cloudflare |
| `XX` | `NULL` | Cloudflare's documented "could not tell" |
| `T1` | `NULL` | a Tor exit, not a country |
| `PHL`, `1.2.3.4`, `<script>`, empty | `NULL` | not a country code |

`geo_lookup_enabled` (default `true`) is the switch. It is checked **before** the header is read, so turning it off means no country is captured at all, while the address, host, path and action are still audited: the switch is a privacy choice, not a logging outage. An unreadable value for the switch leaves capture on, matching the seeded default.

**The header reaching the origin is unverified.** cloudflared is documented to forward `CF-IPCountry`; that it does so on this deployment was not testable from the build environment. The design's response is to degrade rather than guess: if the header never arrives, every request stores `NULL`, the map plots whatever the lookup resolved and counts the rest as not yet located, the card renders a text sentence instead of a map, and nothing raises. The proof by effect after a deploy is one request followed by a read of the newest row: a non-NULL `country` means it arrived, a `NULL` across several requests means it did not, and the fix in that case is a Cloudflare setting rather than code.

There is **no backfill of the column.** Rows written before it existed keep a `NULL` there, and nothing infers one from the address: what the lookup resolves is kept in `ip_geo` beside it rather than written into the audit row.

## The viewer map

`GET /api/logs/geo` returns the map's points - one per rounded coordinate, with the country name, the share of the mode's total and a marker radius - plus the country rollup the table reads and the count of matched rows whose address has no coordinates yet. Four modes answer four different questions about the same rows, and the page's dropdown is a GET form so the mode is in the URL and the view is linkable:

| `mode` | Counts |
|---|---|
| `views` (default) | requests |
| `visitors` | distinct visitor addresses |
| `gated` | requests a code was presented for (`code_id IS NOT NULL`) |
| `blocked` | requests the gate turned away (`action` in `deny`, `access_code_fail`, `access_code_rate_limited`) |

Only the grouping happens in SQL. Ordering, share, radius and the unplotted bucket are decided by `shared/geo.py:build_location_points`, which is pure and unit-tested without a browser.

The map is filterable, and the filters live in the URL like everything else here: a **from** and **to** date (both optional, so the default is all time), a **host** glob, and **valid requests only** - a request the origin actually served, which drops a bounce to the login, a configured redirect, a route miss, a maintenance response, a refused code and a proxy that could not reach its upstream. That judgement needs **two signals**: some served actions log no status at all (an accepted code is `auth_success` with none), and one action covers both outcomes (`proxy` is a 200 when the upstream answered and a 404 when it did not). So it is "not an action that is never content, and not a status that says it failed"; `304` counts as served and an unclassifiable row is kept, because unclassifiable is not evidence of failure. A bare end date means the *end* of that day, not midnight: a filter that says "up to today" has to include today. A junk date is dropped rather than passed on, so a hand-edited query string degrades to "no filter" instead of an error.

The page draws **radius-scaled circle markers**, not a heat layer. Each marker is one rounded coordinate the lookup resolved - about a kilometre of precision - so a heat layer would draw where the provider places its cities rather than where visitors were, and would imply a per-visitor density the data does not contain. The circle area scales with the count instead (radius proportional to the square root, so area tracks the number), which is the honest rendering of what was recorded.

An address the lookup has not placed yet still counts, appears in the totals, and is simply not plotted; "Not yet located" is where those rows are reported rather than guessed at. The card carries the top countries as text as well, so the numbers exist without the picture for a screen reader, a failed tile fetch or an export.

The map's wheel zooms only while the map holds focus: clicking it focuses the
container, clicking away hands the wheel straight back to the page. The wheel is
left off by default because the same wheel scrolls this page and the per-visitor
table below runs long, so a map that always swallowed it would trap the reader on
the way past. Dragging, double-click, the `+`/`-` control and the keyboard work
either way.

`mode` is validated at the API (an unknown value is a `400` naming the accepted four); the page normalizes what it is given and falls back to `views`, so a hand-edited URL renders a page rather than an error.

## Clearing and pruning

Two different removals, and the difference is the point:

- **Prune** (`POST /api/logs/prune`, `confirm=PRUNE`) deletes rows older than the retention window and keeps everything inside it. It reports `{deleted, remaining}` back onto the page that asked. See Retention below.
- **Clear** (`DELETE /api/logs/clear`, `confirm=DELETE`) deletes every audit row. It has no export behind it and no undo, so the management route checks the session, the CSRF pair, the origin and the typed word on the server before it issues the call; the modal is an affordance, not the gate.

The reason clear exists is legibility rather than tidiness. Before `shared/client_ip.py` resolved the visitor address correctly (`4c8617d`), every request was logged against the cloudflared container's own bridge address, so the table was thousands of identical `172.18.x.x` rows and a new visitor address could not be seen among them. Clearing is how fresh addresses become observable. Both pages that offer the controls render the current row count, so an empty table is distinguishable from a table whose rows were just removed.


### Retention

Audit rows are deleted by age, and the age is the `log_retention_days` setting (default `30`, accepted `7..3650`). The environment variable `LOG_RETENTION_DAYS` is what a fresh volume is seeded from; it is not consulted while a stored row exists, and the settings page states which of the two is currently in force.

Rows are removed in exactly two places, and there is deliberately **no scheduler**:

1. **The boot sweep.** `api/app.py:lifespan` calls `prune_audit_logs` once at startup, inside a guarded `try/except`: a failed sweep logs `audit_logs_prune_skipped` and never stops the API from starting. When it deletes anything it logs `audit_logs_pruned` with the count and `reason="boot"`, so a surprise drop in row count has an explanation in the log.
2. **`POST /api/logs/prune`**, on demand, with an optional `days` query (the same `7..3650` range). It returns `{deleted, remaining}`, and the **Prune now** button on `/manage/settings` proxies it after a typed `PRUNE` confirmation so the operator sees both numbers on the page.

Both paths share one function and one window, so the button and the sweep cannot disagree about what counts as expiring.

A row exactly on the cutoff is kept: the window is "older than N days", not "not newer than N days", so a prune at the boundary cannot delete a record that is still inside it. There is no backfill and no archive: a pruned row is gone, which is why the manual control asks for a typed confirmation and the danger styling it does.

**No scheduler, on purpose.** There is no Celery, APScheduler or systemd timer in this stack, and adding one to delete 30-day-old rows is not proportionate. The consequence is honest and worth stating: while the API runs continuously, nothing ages rows out. The table only shrinks on a restart or when someone presses the button. A gateway that has been up for a year with retention set to 30 days will hold much more than 30 days of rows until one of those two happens.

### Fallback rows

When no rule matched, the row carries `matched_action` = the governing fallback (`access_code`, `deny`, or `none`, i.e. the `unmatched_action` setting) with `rule_id` and `rule_group_id` both null, and `action` = what happened (`no_cookie_redirect`, `deny`, `none_gate`). So `action='no_cookie_redirect'` with `matched_action='access_code'` and no `rule_id` is a request that was refused because nothing matched, not because a rule asked for it. A group that matched the host without a matching rule reports the same `matched_action='access_code'` regardless of the setting, because that state is always refused (see Rules → When nothing matches).

`GET /api/warnings`, shadowed groups/rules. The dashboard banner is its only reader in the panel: the old `/manage/warnings` page is gone, because on a healthy gateway the endpoint answers `{groups: [], rules: []}` and the page rendered two empty tables.
`POST /api/dry-run {host,path}`, preview what rule would match.

The second action string a request can carry without a rule behind it is `maintenance_mode`, written by both gate paths while `maintenance_mode` is on. With it, `action` and `matched_action` are both `maintenance_mode` and `rule_id`, `rule_group_id` and `code_id` are all null, so a maintenance refusal is distinguishable from a rule that refused for its own reasons.

## Observability

- `RequestIDMiddleware` → `X-Request-ID` (echoed).
- `structlog` JSON on gateway.
- `CSPMiddleware` (`default-src self`) + `ProxyFixMiddleware` + `X-Forwarded-*`.
- `audit_logs.ip` holds the **visitor** address (max 64 chars), resolved by `shared/client_ip.py`, never the cloudflared container's bridge address.
- `audit_logs.country` holds the **visitor's country** (2 chars), resolved by
  `shared/geo.py` from `CF-IPCountry`, or `NULL` when it is absent, a sentinel, or
  not a country code.
