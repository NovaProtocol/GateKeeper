# Cookie Contract

Three cookies share the apex domain (last two labels of host → `.example.test`).

| Name | Value | Domain | Path | HttpOnly | SameSite | Secure | Max-Age |
|------|-------|--------|------|----------|----------|--------|---------|
| `gatekeeper_token` | `PyJWT HS256` (`SECRET_KEY`, `cid`/`name`, `iss=gatekeeper`, `aud=projectnova.download`, `exp` = `session_lifetime_hours`) | `.<apex>` | `/` | yes | Lax | yes | `session_lifetime_hours`, default 12h |
| `manage_session` | `PyJWT HS256` (`SECRET_KEY`, `sub=manage` `role=manage`, `iss=gatekeeper`, `aud=projectnova.download`, `exp 8h`) | host | `/manage` | yes | Lax | yes | 8h, fixed |
| `gatekeeper_custom_{id}` | `PyJWT HS256` (`SECRET_KEY`, `rid`, `iss=gatekeeper`, `aud=projectnova.download`, `exp` = `session_lifetime_hours`) | `.<apex>` | `/` | yes | Lax | yes | `session_lifetime_hours`, default 12h |

```python
import jwt
from shared.jwt import create_access_token, verify_access_token, create_manage_token, create_custom_token
token = create_access_token(cid, name, expires_hours=12) # HS256, exp 12h, aud projectnova.download
manage = create_manage_token() # 8h, Path /manage
custom = create_custom_token(rid, expires_hours=12) # 12h, rid
data = verify_access_token(token) # checks exp/aud/iss/signature + cid active via api
```

- **Apex** `.example.test` covers `gatekeeper.example.test`, `portfolio.example.test`, etc. One login works everywhere (`SameSite=Lax`).
- **Expiry**: the two visitor cookies take their lifetime from the `session_lifetime_hours` setting (`1..720`, default `12`), which is applied to the JWT `exp` **and** to the cookie `Max-Age` from a single read so the two can never disagree. `manage_session` is fixed at `8h` and does not follow that setting, because an admin session and a visitor session are different trust levels. Revocation is `codes.active=0` via `api:8002`; expired `jwt.ExpiredSignatureError` → `302 /login`.
- Changing the setting does not retime a cookie that is already issued: existing visitors keep the lifetime they were given until they log in again.
- **SameSite=Lax** allows top-level navigation across subdomains to carry cookies; iframe on same apex works, cross-site does not.
- Rotate `SECRET_KEY` → all cookies invalid.

## Validation

```python
token = request.cookies.get("gatekeeper_token")
data = verify_access_token(token); code = data["cid"] if data else None
data = verify_access_token(token)
if not data: raise
row = await session.execute(select(Code).where(Code.id==data["cid"], Code.active==True)) # cid from JWT, active kill via api
```

Bad signature, missing or inactive code → unauthenticated → `302` to login.
