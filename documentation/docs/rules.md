# Rules & Rule Groups

```sql
rule_groups(name unique, domain, display_order, is_default)
rules(group_id, path, action, custom_password_hash, custom_password_salt, display_order, is_default, active)
```

Resolution and the unmatched-request decision live in `shared/gate.py`; both the `forward_auth` check and the wildcard proxy call it, so they cannot drift apart.

- `display_order` decides priority, lower first. `*.*/*` default group is pinned bottom.
- `domain` supports `*` prefix (`*.example.test`).
- `path` uses `/*` prefix match, and it is **exact** otherwise. `/reports` matches only that one path; `/reports/*` is what covers `/reports/daily/`.
- `action`: `access_code` (check cookie/magic link), `none` (allow), `custom_password` (per-rule password), `deny` (403).
- `active`: whether the rule takes part in resolution at all. `true` on every rule that existed before the column arrived, and on everything the panel creates. An **inactive rule is skipped**: see [Deactivating a rule](#deactivating-a-rule).
- `allow_ip`, `allow_time`, `rate_limit` are **reserved**: stored, not enforced on hot path.

A rule with `action = none` allows the request, and the gateway may then answer it itself with a [custom page](custom-pages.md) instead of proxying to the upstream. The page never changes what the rule decides: it only runs where the rule has already said `none`.

## Deactivating a rule

`/manage/rules/{gid}` carries a **Status** switch per rule (`PUT /api/rules/{rid}` with `active`). It is a state control and nothing else: it does not delete, it does not ask for a confirmation, and flipping it back restores exactly the previous behaviour.

**Skipping is fall-through, not deny.** An inactive rule is invisible to resolution, so the request continues down the group and normally meets the group's `/*` catch-all, which is the operator's own standing policy for everything they have not named. The switch is therefore "not this rule", never "not this request":

| Scenario | Result |
|----------|--------|
| A narrower rule is switched off | The next matching rule below it decides, normally the catch-all |
| A broad rule is switched off | A rule below it that could never fire starts matching again |
| Every rule matching the path is switched off | The group matched the host with no matching active rule, so the request is **refused**: the fail-closed branch above, unchanged |
| The catch-all is switched off | **Not possible**: `400 the catch-all cannot be deactivated` |

The last row is the load-bearing guard, and it sits beside `cannot delete default rule` / `cannot move default rule` / `cannot change default rule path`. The catch-all *is* the fallback, so switching it off would leave every path in its group that no narrower rule names refused, one switch making a whole host answer nothing, which is the failure the mandatory-catch-all invariant exists to prevent. The control is rendered `disabled` with the reason in its `title`, and the panel logs `rule_active_refused` if the API refuses it anyway.

`active` is not nullable, and a **missing value reads as active** on every path, the ORM, the gateway's 5-second cache and the backup validator. That is deliberate: an API that does not send the field, or a cache built before the column existed, must not be able to silence every rule at once.

Audit consequence: a row records whichever rule **actually matched**, so a previously-shadowed path simply starts resolving differently and the trail says so. Nothing rewrites history.

## When nothing matches

Two different situations used to look identical to the gate, and one of them leaked. `shared/gate.py` now separates them, and both gate paths (`forward_auth` and the wildcard proxy) go through it:

| Situation | Result |
|-----------|--------|
| A rule matched the path | That rule's `action` |
| A group matched the host, no rule matched the path | **Always** redirect to login |
| No group matched the host at all | `settings` `unmatched_action` |

A group ends in a `/*` catch-all, so "group matched, no rule matched" means that catch-all is missing or has been reordered below a narrower rule. The gate refuses unconditionally in that state and the `unmatched_action` setting cannot change it. A setting that could would turn a data mistake into a silent bypass, which is exactly how the previous behaviour (`if rule is None: pass` in the proxy path, while `forward_auth` redirected) leaked: the two paths disagreed about the same request, and the only reason it never showed was that every group happened to carry a catch-all.

That catch-all is no longer a convention nobody enforces. See the next section.

`unmatched_action` applies only when the host is in no group. Values: `access_code` (default) redirects to login, `deny` returns `403`, `none` proxies without auth. Set it on [Management UI](manage-panel.md) → Settings, or with `PUT /api/settings/unmatched_action`; anything else is refused with `400 must be one of access_code, deny, none` in both places. It defaults to `access_code` when the row or the setting API is unavailable, so a missing value gates rather than opens.

Worth knowing before reaching for it: the seeded default group is `*.*/*`, which matches **every** host, so normally no request can reach the "no group matched" branch. It becomes reachable when the default group is missing or its `domain` has been changed away from `*.*/*`. The setting is therefore a backstop for a broken default group, not a per-host policy dial; the middle row of the table above is the state a normal misconfiguration actually produces, and that one is always refused.

## Reordering

Both lists are ordered in the UI with ▲/▼ buttons (no drag, no JS dependency) and the `Order` column shows the real position (1, 2, 3…) rather than the raw sparse `display_order`. The arrows are disabled where the API would refuse or no-op: on the first/last row, and on the default group. The real position is a deliberate choice, renaming and deleting rows leave gaps in `display_order`, so a contiguous list is what an operator can actually reason about; the stored value stays visible in the number's `title`.

An inactive rule keeps its arrows and its edit control. Switching a rule off does not freeze it: reordering one while it is off is how a rule is staged before it is switched on.

Underlying endpoints, both requiring `X-API-Key` (base64 of UTF-8 `MANAGE_PASSWORD`; `Authorization: Bearer` and legacy `X-Internal-Api-Key` carry the same value):

- `PUT /api/groups/{gid}/order {"direction": "up|down"}`, `400 cannot reorder default`, `400 cannot swap with default`.
- `PUT /api/rules/{rid}/order {"direction": "up|down"}` returns `400 direction must be up|down`, `400 cannot move default rule`, or `400 cannot swap with default rule`.

Each swap trades `display_order` with the adjacent row; at the ends the API returns `{"ok": true}` without changing anything.

## Editing a group

`POST /manage/groups/{gid}/edit` (manage session) proxies `PUT /api/groups/{gid}` with `name` and `domain`. Only the fields actually submitted are sent, so a rename never carries a `domain` the caller did not touch.

The default group is the catch-all the gate falls back to, so its **`domain` is fixed**: the modal disables the input, and the API refuses a change with `400 cannot change default domain`, matching the neighbouring `cannot reorder default` / `cannot delete default` guards. Its **`name` stays editable**.

Validation mirrors `PUT /api/rules/{rid}`, each field is checked only when present, so a pure rename cannot be refused for an unrelated reason:

| Response | When |
|----------|------|
| `400 name required` | `name` present but empty |
| `400 domain required` | `domain` present but empty |
| `400 invalid domain` | `domain` fails `is_valid_host`, `*/` / `*.example.test` / `*.*/*` all pass |
| `400 cannot change default domain` | `domain` present on the default group |
| `409 group exists` | `name` collides with another group (`name` is `unique`) |
| `404 not found` | no such group |

`GET /api/groups` reports `is_default`, which is also how the lifespan seed finds the default group, keyed on the flag rather than on the name `*.*/*`, so renaming it cannot cause a second default group to be seeded on restart.

## The mandatory catch-all

Every group has exactly one `/*` catch-all, it carries `rules.is_default = 1`, and it is always last. The gate's fail-closed rule above depends on it: without a catch-all a group refuses every path it does not name, which is safe but surprising, and a catch-all that is not last leaves a rule behind it that can never fire.

The flag is what makes that verifiable. `is_default` is set by the migration on an existing database, by `POST /api/groups` on a new one, and re-established on every boot by the backfill in `shared/rule_defaults.py`.

### The guards

| Attempt | Response |
|---------|----------|
| `POST /api/groups/{gid}/rules` with `path = "/*"` | `400 path /* is reserved` |
| `PUT /api/rules/{rid}` on a non-default rule with `path = "/*"` | `400 path /* is reserved` |
| `PUT /api/rules/{rid}` on the default rule with a different `path` | `400 cannot change default rule path` |
| `PUT /api/rules/{rid}` on the default rule with `active: false` | `400 the catch-all cannot be deactivated` |
| `PUT /api/rules/{rid}/order` on the default rule | `400 cannot move default rule` |
| `PUT /api/rules/{rid}/order` where the neighbour is the default rule | `400 cannot swap with default rule` |
| `DELETE /api/rules/{rid}` on the default rule | `400 cannot delete default rule` |

`/*` is reserved rather than merely protected from delete, because a second whole-host rule would sit behind the first and never fire, silently. The one thing that stays editable on the catch-all is its `action`: flipping a group's default policy from `access_code` to `none` is a legitimate operation and is how the seeded project groups are set up.

**Deleting the group is the only way to remove its catch-all**, and a new group always arrives with one.

The manage UI shows these controls rather than hiding them: the default group's delete button, the catch-all's delete button and the catch-all's status switch are rendered `disabled` with a `title` explaining why, so the panel never leaves an operator guessing whether a control is missing or refused.

### New groups gate by default

`POST /api/groups` seeds `Rule(path="/*", action="access_code", display_order=0, is_default=True)` for the group it just created. Gating is the default because a public path has to be a deliberate `none` rule, not the absence of one. The two seeded project groups keep the `none` catch-all they have always had, and the default `*.*/*` group keeps `access_code`.

### Where a new rule lands

A rule added through the API takes effect on the first request: the catch-all is renumbered last, so a new rule lands above it. The old trap (a rule added under an existing `/*` that could never fire, with no error anywhere) is now prevented rather than merely diagnosable.

Order within a group is otherwise what it was. The migration renumbers each group's rules `0..n-1` in their existing ascending order with the catch-all moved to the end, and a catch-all that was already last produces no change at all.

Shadowing is still possible and still reported: `GET /api/warnings` reports `/*` rules that hide later rules, and the dashboard renders the result as a banner that appears only when there is something to report. An **inactive** rule is never reported as the shadower, it is skipped, so it hides nothing and the warning would be false, but it is still reported as the rule being shadowed, because that rule cannot take effect even after it is switched back on. The old `/manage/warnings` page rendered two empty tables on a healthy gateway and is gone; the endpoint it read is unchanged.

## Testing a rule before saving

The add and edit modals on a group's page have a **Test before saving** control beside Save. It sends the typed path, and a host derived from the group, to `/manage/rules/test`, which runs the key-gated `POST /api/dry-run` against the **stored** rules. The verdict renders in the modal footer:

```
gate: access_code via portfolio.example.test · /private/*
shadowed: /private/reports, /private/drafts
```

The first line is what the gate would do with that host and path right now. The second appears only when the response carries a warning, and it names the rules that would never fire.

The host is derived because a rule has no host of its own: the group's hostname, or `probe.<suffix>` for a `*.<suffix>` group, or `probe.example.test` for the default `*.*/*` group. That is sufficient to answer "which rule wins for this path in this group", which is the question the arrows exist for.

`POST /api/dry-run` also reports `skipped_inactive`: the rules that matched the path and were passed over because they are switched off. "This resolves to the catch-all" and "this resolves to the catch-all *because the rule you are looking at is off*" are different facts, and the probe can now say which one it is.

**Shadowed** means a rule above this path matches first and wins. Rules are evaluated top to bottom and the first match takes the request, so a rule placed below a broader one is dead: it is stored, it is listed, it has a position, and it never governs anything. There is no error anywhere when this happens, which is why the modal asks the question before the rule is saved rather than leaving the dashboard banner to report it afterwards.

The button is advisory and changes nothing. It does not create the rule, and pressing Save afterwards behaves exactly as it would have without pressing Test.
