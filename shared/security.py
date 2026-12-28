from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from urllib.parse import urlsplit

from fastapi import Request


def hash_custom_password(password: str, salt: str | None = None) -> tuple[str, str]:
    if salt is None:
        salt = secrets.token_hex(32)
    h = hashlib.pbkdf2_hmac("sha512", password.encode(), salt.encode(), 100000)
    return h.hex(), salt


def verify_custom_password(password: str, hash_hex: str, salt: str) -> bool:
    h = hashlib.pbkdf2_hmac("sha512", password.encode(), salt.encode(), 100000)
    return hmac.compare_digest(h.hex(), hash_hex)


def mask_code(code: str) -> str:
    if len(code) <= 8:
        return code[:2] + "***" + code[-2:]
    return code[:4] + "***" + code[-4:]


def api_key_for_password(password: str) -> str:
    """Standard base64 of the UTF-8 management password, never decoded.

    This is the value API callers send as X-API-Key (or Authorization: Bearer
    or the legacy X-Internal-Api-Key). An empty password has no usable key.
    """
    return base64.b64encode((password or "").encode("utf-8")).decode("ascii")


def host_matches(pattern: str, host: str) -> bool:
    pattern = pattern.lower().strip()
    host = host.lower().strip().split(":")[0]
    if pattern == "*.*/*" or pattern == "*.*":
        return True
    p = pattern.split("/")[0]
    if p == "*.*":
        return True
    if p.startswith("*."):
        apex = p[2:]
        return host == apex or host.endswith("." + apex)
    return host == p


def path_matches(pattern: str, path: str) -> bool:
    pat = pattern.split("?")[0]
    if pat.endswith("/*"):
        prefix = pat[:-1]
        if prefix == "/":
            return True
        if path == prefix.rstrip("/"):
            return True
        return path.startswith(prefix)
    return path == pat


def is_valid_host(host: str) -> bool:
    import re

    if not host:
        return False
    if host == "*.*/*" or host == "*.*":
        return True
    h = host.split("/")[0].lower()
    return bool(re.match(r"^(\*\.)?[a-z0-9-]+(\.[a-z0-9.-]+)?$", h))


def apex_domain(host: str) -> str:
    host = host.split(":")[0].lower()
    parts = host.split(".")
    if len(parts) < 2:
        return host
    return ".".join(parts[-2:])


def safe_redirect_target(target: str, apex: str) -> bool:
    """True when a post-login target stays on this site.

    A relative path is fine. An absolute one must be http(s) and land on the apex
    or one of its subdomains, otherwise the login pages become an open redirect.
    """
    parts = urlsplit(target)
    if not parts.scheme and not parts.netloc:
        return target.startswith("/")
    if parts.scheme in ("http", "https") and parts.netloc:
        host = parts.netloc.split(":")[0].lower()
        return host == apex or host.endswith("." + apex)
    return False


def same_origin(request: Request, apex: str | None = None) -> bool:
    """True when the request's Origin or Referer names this site.

    The management console and the gateway had one copy each, differing only in
    how they resolved the apex. Both resolve it the same way now.
    """
    origin = request.headers.get("Origin") or request.headers.get("Referer") or ""
    if not origin:
        return False
    host = (urlsplit(origin).hostname or "").lower()
    forwarded = request.headers.get("X-Forwarded-Host") or request.headers.get("Host", "")
    current = forwarded.split(",")[0].strip().split(":")[0].lower()
    if apex is None:
        apex = apex_domain(current) if current else "projectnova.download"
    return host in (current, apex) or host.endswith("." + apex)
