"""The one outbound HTTP client both services use to reach the API.

Management and the auth gateway had their own copy of the same four helpers: the
process-wide client, the JSON headers with the API key, the base URL and the code
lookup. They were identical, which means a timeout change or a header change had
to be made twice, and could be made once.
"""

from __future__ import annotations

import os

import httpx

from shared.config import get_config
from shared.models import Code
from shared.security import api_key_for_password

_client: httpx.AsyncClient | None = None


def client() -> httpx.AsyncClient:
    """The process-wide outbound client."""
    global _client
    if _client is None:
        _client = httpx.AsyncClient(timeout=httpx.Timeout(10.0))
    return _client


def reset() -> None:
    """Drop the cached client. Tests call this between cases."""
    global _client
    _client = None


def base() -> str:
    return os.environ.get("API_HTTP_ADDR", "http://api:8002")


def headers() -> dict[str, str]:
    """JSON plus the current API key, derived from MANAGE_PASSWORD at call time.

    The key is standard base64 of the UTF-8 management password. It is not
    cached, so a changed configuration or a monkeypatched test setting is picked
    up on the next call. An empty password sends no key and the API refuses it.
    """
    out: dict[str, str] = {"Content-Type": "application/json"}
    key = api_key_for_password(get_config().MANAGE_PASSWORD)
    if key:
        out["X-API-Key"] = key
    return out


async def verify_code_value(code_val: str) -> Code | None:
    """Resolve an access code by its value, or None when the API does not know it."""
    if not code_val:
        return None
    try:
        resp = await client().post(
            f"{base()}/api/auth/verify-code",
            json={"code": code_val},
            headers=headers(),
            timeout=2.0,
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
        code = Code(code=code_val, label=data.get("label"), display_name=data.get("display_name"))
        code.id = data.get("code_id", 0)  # type: ignore[attr-defined]
        code.active = True  # type: ignore[attr-defined]
        return code
    except Exception:
        return None


async def verify_code_by_id(cid: int) -> Code | None:
    """Resolve an access code by id, or None when the API does not know it."""
    try:
        resp = await client().post(
            f"{base()}/api/auth/verify-code-id",
            json={"cid": cid},
            headers=headers(),
            timeout=2.0,
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
        code = Code(
            code=data.get("code", ""),
            label=data.get("label"),
            display_name=data.get("display_name"),
        )
        code.id = data.get("code_id", cid)  # type: ignore[attr-defined]
        code.active = True  # type: ignore[attr-defined]
        if not code.code:
            # The API may omit the value; the mask renders without it.
            code.code = "***"
        return code
    except Exception:
        return None
