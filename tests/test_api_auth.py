"""Full-coverage API key authentication derived from MANAGE_PASSWORD.

The API key is standard base64 of the UTF-8 management password. It is accepted
through X-API-Key, Authorization: Bearer and the legacy X-Internal-Api-Key
header, all carrying that same base64 value. Every /api route and method is
covered by middleware, including the GETs that used to be keyless.
"""

from __future__ import annotations

import base64
from typing import Any

import pytest

import api.app as api_module
from shared import api_client
from shared.config import get_config
from shared.jwt import create_manage_token
from tests.conftest import TEST_API_KEY

PASSWORD = "test-manage-password"
API_KEY_HEADERS = {"X-API-Key": TEST_API_KEY}


def _b64(value: str) -> str:
    return base64.b64encode(value.encode("utf-8")).decode("ascii")


def _api_routes() -> list[tuple[str, str]]:
    """Every path+method pair the API exposes under /api."""
    pairs: list[tuple[str, str]] = []
    for path, operations in api_module.app.openapi()["paths"].items():
        if not (path == "/api" or path.startswith("/api/")):
            continue
        for method in operations:
            if method.lower() in {"get", "post", "put", "delete", "patch", "head", "options"}:
                pairs.append((method.upper(), path))
    return sorted(pairs)


# --------------------------------------------------------------------------- #
# Every /api route and method is protected
# --------------------------------------------------------------------------- #


def test_the_route_census_is_not_empty_and_includes_previously_open_gets() -> None:
    pairs = set(_api_routes())
    for expected in (
        ("GET", "/api/routes"),
        ("GET", "/api/pages"),
        ("GET", "/api/groups"),
        ("GET", "/api/groups/{gid}/rules"),
        ("GET", "/api/codes"),
        ("GET", "/api/codes/{cid}"),
        ("GET", "/api/logs"),
        ("GET", "/api/logs/top"),
        ("GET", "/api/logs/geo"),
        ("GET", "/api/logs/export"),
        ("GET", "/api/logs/by-ip"),
        ("GET", "/api/logs/ip/{address}"),
        ("GET", "/api/ip"),
        ("GET", "/api/warnings"),
        ("GET", "/api/settings"),
        ("GET", "/api/settings/{key}"),
        ("GET", "/api/backup"),
        ("POST", "/api/dry-run"),
    ):
        assert expected in pairs, f"{expected} missing from the route census"


def _sample_path(path: str) -> str:
    return (
        path.replace("{rid}", "1")
        .replace("{pid}", "1")
        .replace("{gid}", "1")
        .replace("{cid}", "1")
        .replace("{key}", "unmatched_action")
        .replace("{address}", "203.0.113.10")
    )


@pytest.mark.parametrize(("method", "path"), _api_routes())
def test_every_api_route_refuses_a_missing_key(client: Any, method: str, path: str) -> None:
    r = client.request(method, _sample_path(path), follow_redirects=False)
    assert r.status_code == 401, f"{method} {path} did not require auth"


@pytest.mark.parametrize(("method", "path"), _api_routes())
def test_every_api_route_refuses_a_wrong_key(client: Any, method: str, path: str) -> None:
    r = client.request(
        method,
        _sample_path(path),
        headers={"X-API-Key": "not-the-key"},
        follow_redirects=False,
    )
    assert r.status_code == 401, f"{method} {path} accepted a wrong key"


def test_a_future_api_path_is_covered_by_the_middleware(client: Any) -> None:
    assert client.get("/api/future/not-yet-a-route").status_code == 401
    assert client.get("/api").status_code == 401
    with_key = client.get("/api/future/not-yet-a-route", headers=API_KEY_HEADERS)
    assert with_key.status_code == 404


def test_health_stays_public(client: Any) -> None:
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


# --------------------------------------------------------------------------- #
# Accepted header forms and rejected passwords
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "headers",
    [
        {"X-API-Key": TEST_API_KEY},
        {"Authorization": f"Bearer {TEST_API_KEY}"},
        {"X-Internal-Api-Key": TEST_API_KEY},
    ],
    ids=["x-api-key", "bearer", "legacy"],
)
def test_all_three_header_forms_are_accepted(client: Any, headers: dict[str, str]) -> None:
    r = client.get("/api/routes", headers=headers)
    assert r.status_code == 200, r.text


@pytest.mark.parametrize(
    "headers",
    [
        {"X-API-Key": "test-manage-password"},
        {"Authorization": "Bearer test-manage-password"},
        {"X-Internal-Api-Key": "test-manage-password"},
        {"X-API-Key": _b64("not-the-management-password")},
        {"Authorization": f"Basic {TEST_API_KEY}"},
    ],
    ids=["x-api-key-plain", "bearer-plain", "legacy-plain", "wrong-password", "wrong-scheme"],
)
def test_the_gate_password_and_other_values_are_not_accepted(
    client: Any, headers: dict[str, str]
) -> None:
    r = client.get("/api/routes", headers=headers)
    assert r.status_code == 401


def test_empty_manage_password_fails_closed(client: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    config = get_config()
    monkeypatch.setattr(config, "MANAGE_PASSWORD", "")

    assert client.get("/api/routes").status_code == 401
    assert client.get("/api/routes", headers={"X-API-Key": ""}).status_code == 401
    assert client.get("/api/routes", headers={"X-API-Key": TEST_API_KEY}).status_code == 401
    assert client.get("/api/routes", headers={"Authorization": "Bearer "}).status_code == 401


# --------------------------------------------------------------------------- #
# The shared client derives the key at call time
# --------------------------------------------------------------------------- #


def test_api_client_headers_use_standard_base64_at_call_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = get_config()
    monkeypatch.setattr(config, "MANAGE_PASSWORD", "first-password")
    first = api_client.headers()
    assert first["X-API-Key"] == _b64("first-password")
    assert "X-Internal-Api-Key" not in first

    monkeypatch.setattr(config, "MANAGE_PASSWORD", "second-password")
    second = api_client.headers()
    assert second["X-API-Key"] == _b64("second-password")

    monkeypatch.setattr(config, "MANAGE_PASSWORD", "")
    assert "X-API-Key" not in api_client.headers()


# --------------------------------------------------------------------------- #
# No password or key leaks
# --------------------------------------------------------------------------- #


def test_auth_failure_does_not_log_or_return_the_password_or_key(
    client: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    logged: list[Any] = []
    monkeypatch.setattr(api_module, "_log", lambda msg, **kw: logged.append((msg, kw)))

    r = client.get("/api/routes", headers={"X-API-Key": "wrong-value"})

    assert r.status_code == 401
    assert PASSWORD not in r.text
    assert TEST_API_KEY not in r.text
    rendered = repr(logged)
    assert PASSWORD not in rendered
    assert TEST_API_KEY not in rendered


# --------------------------------------------------------------------------- #
# Manual /manage/login is unchanged
# --------------------------------------------------------------------------- #


def test_manual_manage_login_still_uses_the_plaintext_password_and_not_the_api_key(
    manage_client: Any,
) -> None:
    good = manage_client.post(
        "/manage/login",
        data={"manage_password": PASSWORD, "csrf_token": "t"},
        cookies={"csrf_token": "t"},
        headers={"Origin": "http://testserver"},
        follow_redirects=False,
    )
    assert good.status_code == 302
    assert any(h.startswith("manage_session=") for h in good.headers.get_list("set-cookie")), (
        "a correct manual login must still set manage_session"
    )

    as_api_key = manage_client.post(
        "/manage/login",
        data={"manage_password": TEST_API_KEY, "csrf_token": "t"},
        cookies={"csrf_token": "t"},
        headers={"Origin": "http://testserver"},
        follow_redirects=False,
    )
    assert as_api_key.status_code == 401, "the base64 API key is not a manage login password"

    wrong = manage_client.post(
        "/manage/login",
        data={"manage_password": "wrong", "csrf_token": "t"},
        cookies={"csrf_token": "t"},
        headers={"Origin": "http://testserver"},
        follow_redirects=False,
    )
    assert wrong.status_code == 401


def test_manage_session_does_not_authenticate_the_api(client: Any) -> None:
    token = create_manage_token()
    r = client.get("/api/routes", cookies={"manage_session": token})
    assert r.status_code == 401
