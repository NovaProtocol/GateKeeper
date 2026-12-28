"""Public /api/* proxy on manage hosts through the auth gateway.

On a GateKeeper manage host the API is reachable at /api/* without a gate
cookie or access code because the API enforces its own key on every request.
The gateway proxies those paths to gatekeeper_api:8002 before maintenance and
rule checks, forwards the auth headers, and leaves /api/authz/forward-auth
gateway-internal. Project hosts keep their own /api/* behavior.
"""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, ClassVar

import httpx
import pytest

from shared.models import CustomPage
from tests.conftest import TEST_API_KEY
from tests.test_gateway_failclosed import (
    _unique_ip,
    gateway_module,
    install_cache,
    make_group,
    make_route,
)

HOST = "portfolio.projectnova.download"
MANAGE_HOSTS = (
    "gatekeeper",
    "gatekeeper.projectnova.download",
    "projectnova.download",
    "localhost",
    "127.0.0.1",
)
APEX = "projectnova.download"
PASSWORD = "test-manage-password"


@pytest.fixture(autouse=True)
def _isolate_gateway_state() -> Any:
    module = gateway_module()
    saved = (
        module._CacheGroups,
        module._CacheRoutes,
        module._CachePages,
        module._CacheTs,
        dict(module._SettingCache),
    )
    module.api_client.reset()
    yield
    module._CacheGroups, module._CacheRoutes, module._CachePages, module._CacheTs = (
        saved[0],
        saved[1],
        saved[2],
        saved[3],
    )
    module._SettingCache.clear()
    module._SettingCache.update(saved[4])
    module.api_client.reset()


class _ApiRecorder:
    """Stands in for the API connection; records what the gateway dialled."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self._client = httpx.AsyncClient(transport=httpx.MockTransport(self._handle))

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(
            {
                "method": request.method,
                "url": str(request.url),
                "headers": {k.lower(): v for k, v in request.headers.items()},
                "content": request.content,
            }
        )
        if request.url.host == "gatekeeper_api":
            return httpx.Response(
                200,
                json={"via": "gatekeeper_api", "path": request.url.path},
                headers={"Content-Type": "application/json"},
            )
        return httpx.Response(
            200,
            text="upstream-ok",
            headers={"Content-Type": "text/plain"},
        )

    def __call__(self) -> httpx.AsyncClient:
        return self._client

    async def aclose(self) -> None:
        await self._client.aclose()


@pytest.fixture()
def api_recorder(monkeypatch: pytest.MonkeyPatch) -> Any:
    recorder = _ApiRecorder()
    module = gateway_module()
    monkeypatch.setattr(module, "_get_httpx", recorder)
    yield recorder
    import asyncio

    asyncio.run(recorder.aclose())


class _UpstreamHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    hits: ClassVar[list[str]] = []

    def do_GET(self) -> None:
        type(self).hits.append(self.path)
        body = b"upstream-ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture(scope="module")
def upstream() -> Any:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _UpstreamHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    _UpstreamHandler.hits.clear()
    yield ("127.0.0.1", server.server_address[1])
    server.shutdown()
    server.server_close()


def _api_calls(recorder: _ApiRecorder) -> list[dict[str, Any]]:
    return [r for r in recorder.requests if r["url"].startswith("http://gatekeeper_api:8002")]


def _request(
    client: Any,
    host: str,
    path: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    **kwargs: Any,
) -> Any:
    merged = {"X-Forwarded-Host": host, "CF-Connecting-IP": _unique_ip()}
    merged.update(headers or {})
    return client.request(method, path, headers=merged, follow_redirects=False, **kwargs)


@pytest.mark.parametrize("host", MANAGE_HOSTS)
def test_public_api_is_proxied_on_every_manage_host(
    gateway_client: Any, api_recorder: _ApiRecorder, host: str
) -> None:
    # Maintenance on and a deny rule would both stop the gate path. The public
    # API must be proxied before either check, and it reaches gatekeeper_api.
    cache = gateway_module()._SettingCache
    cache["maintenance_mode"] = (time.monotonic(), "true")
    install_cache([make_group(1, "manage", host, [("/api/*", "deny"), ("/*", "deny")])])

    response = _request(
        gateway_client,
        host,
        "/api/routes?view=full",
        headers={
            "X-API-Key": TEST_API_KEY,
            "Authorization": f"Bearer {TEST_API_KEY}",
            "X-Internal-Api-Key": TEST_API_KEY,
        },
    )

    assert response.status_code == 200, response.text
    assert response.json() == {"via": "gatekeeper_api", "path": "/api/routes"}
    assert len(api_recorder.requests) == 1
    hit = api_recorder.requests[0]
    assert hit["method"] == "GET"
    assert hit["url"] == "http://gatekeeper_api:8002/api/routes?view=full"
    assert hit["headers"]["x-api-key"] == TEST_API_KEY
    assert hit["headers"]["authorization"] == f"Bearer {TEST_API_KEY}"
    assert hit["headers"]["x-internal-api-key"] == TEST_API_KEY
    assert hit["headers"]["x-forwarded-host"] == host


@pytest.mark.parametrize("method", ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
def test_public_api_proxy_forwards_every_method_and_body(
    gateway_client: Any, api_recorder: _ApiRecorder, method: str
) -> None:
    install_cache([make_group(1, "manage", "gatekeeper", [("/*", "none")])])
    payload = b'{"probe": true}' if method in ("POST", "PUT", "PATCH") else b""

    response = _request(
        gateway_client,
        "gatekeeper",
        "/api/settings/unmatched_action",
        method=method,
        headers={
            "X-API-Key": TEST_API_KEY,
            "Content-Type": "application/json",
            **({"Content-Length": str(len(payload))} if payload else {}),
        },
        content=payload,
    )

    assert response.status_code == 200
    hit = api_recorder.requests[-1]
    assert hit["method"] == method
    assert hit["url"] == "http://gatekeeper_api:8002/api/settings/unmatched_action"
    if payload:
        assert hit["content"] == payload


def test_forward_auth_stays_gateway_internal(
    gateway_client: Any, api_recorder: _ApiRecorder
) -> None:
    install_cache(
        [make_group(1, "manage", "gatekeeper.projectnova.download", [("/*", "access_code")])]
    )

    get_response = _request(
        gateway_client,
        "gatekeeper.projectnova.download",
        "/api/authz/forward-auth",
        headers={"X-Forwarded-Uri": "/private"},
    )
    post_response = _request(
        gateway_client,
        "gatekeeper.projectnova.download",
        "/api/authz/forward-auth",
        method="POST",
    )

    assert get_response.status_code == 302
    assert get_response.headers["Location"].startswith(
        "https://gatekeeper.projectnova.download/login?redirect="
    )
    assert post_response.status_code == 404
    assert _api_calls(api_recorder) == [], "forward-auth must never be proxied to the API"


def test_non_api_paths_on_manage_hosts_still_use_the_gate_and_management(
    gateway_client: Any, api_recorder: _ApiRecorder
) -> None:
    cache = gateway_module()._SettingCache
    cache["maintenance_mode"] = (time.monotonic(), "true")
    install_cache([make_group(1, "manage", "gatekeeper", [("/*", "none")])])

    response = _request(gateway_client, "gatekeeper", "/manage/settings")

    assert response.status_code == 200
    assert _api_calls(api_recorder) == []
    assert any(
        r["url"].startswith("http://gatekeeper_management:8003/manage/settings")
        for r in api_recorder.requests
    )


def test_a_project_host_api_path_is_not_hijacked_or_proxied_to_the_api(
    gateway_client: Any, api_recorder: _ApiRecorder, upstream: Any
) -> None:
    _UpstreamHandler.hits.clear()
    install_cache(
        [make_group(1, "portfolio", HOST, [("/*", "none")])],
        [make_route(HOST, *upstream)],
    )

    response = _request(
        gateway_client,
        HOST,
        "/api/project-data",
        headers={"X-API-Key": TEST_API_KEY},
    )

    assert response.status_code == 200
    assert response.text == "upstream-ok"
    assert _api_calls(api_recorder) == []
    assert any(r["url"].startswith("http://127.0.0.1:") for r in api_recorder.requests)


def test_a_project_host_api_path_is_still_gated_by_its_own_rules(
    gateway_client: Any, api_recorder: _ApiRecorder
) -> None:
    install_cache([make_group(1, "portfolio", HOST, [("/*", "access_code")])])

    response = _request(gateway_client, HOST, "/api/project-data")

    assert response.status_code == 302
    assert response.headers["Location"].startswith(
        "https://gatekeeper.projectnova.download/login?redirect="
    )
    assert _api_calls(api_recorder) == []


def test_custom_pages_cannot_shadow_the_api_on_manage_hosts(
    gateway_client: Any, api_recorder: _ApiRecorder
) -> None:
    module = gateway_module()
    page = CustomPage(pattern="gatekeeper.projectnova.download/api/*", body="SHADOWED")
    page.id = 1
    page.active = True
    page.display_order = 0
    install_cache(
        [make_group(1, "manage", "gatekeeper.projectnova.download", [("/*", "none")])],
        [],
        [page],
    )

    response = _request(gateway_client, "gatekeeper.projectnova.download", "/api/routes")

    assert response.status_code == 200
    assert response.json()["via"] == "gatekeeper_api"
    assert "SHADOWED" not in response.text
    assert module._is_control_plane("gatekeeper.projectnova.download", "/api", APEX)
    assert module._is_control_plane("gatekeeper.projectnova.download", "/api/routes", APEX)
    assert not module._is_control_plane(HOST, "/api/routes", APEX)


def test_public_api_does_not_require_or_use_the_manage_cookie(
    gateway_client: Any, api_recorder: _ApiRecorder
) -> None:
    """The API's own key check is the only authentication in front of it."""
    install_cache([make_group(1, "manage", "gatekeeper", [("/*", "access_code")])])

    response = _request(gateway_client, "gatekeeper", "/api/routes")

    assert response.status_code == 200
    assert api_recorder.requests[0]["url"] == "http://gatekeeper_api:8002/api/routes"
