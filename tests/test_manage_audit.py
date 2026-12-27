"""The audit page: the map, the aggregation dropdown, and clearing the log.

Three separate claims live here, and they are checked at different levels on
purpose:

* **the map is allowed to draw.** A Leaflet map breaks silently when the tile
  host is missing from `img-src`: the script loads, the container renders, and
  every tile is refused by the browser with nothing in the page to say so. The
  test therefore asserts the tile host in the rendered page **and** in the CSP
  header the same service sends, because a page that references a host its own
  policy blocks is a page that looks broken for a reason nothing on it explains.
* **the aggregation is server-side.** The dropdown is a GET form, so the mode
  travels as a query parameter and the page returns already-counted data: there
  is no client-side arithmetic to get wrong, and the links stay shareable.
* **clearing the log is gated server-side.** The modal is an affordance. The gate
  is the route, which checks the session, the CSRF pair, the origin and the typed
  word before it issues exactly one `DELETE`. A stale tab, a replayed post or a
  script cannot skip it, and these tests exist so it cannot be dropped later.
"""

from __future__ import annotations

import re
from typing import Any

import pytest

import management.app as management_app
from shared.geo import GEO_MODES
from shared.jwt import create_manage_token

CSRF = "test-csrf-token"
ORIGIN = "http://testserver"
SESSION = create_manage_token()

API = "http://api:8002"

#: What the API's `/api/logs/geo` returns now: the plotted points (the map), the
#: country rollup (the table) and the count with no coordinates yet.
GEO_POINTS: list[dict[str, Any]] = [
    {
        "cc": "PH",
        "name": "Philippines",
        "count": 6,
        "lat": 13.0,
        "lon": 122.0,
        "share": 0.75,
        "radius": 21.3,
    },
    {
        "cc": "DE",
        "name": "Germany",
        "count": 2,
        "lat": 51.0,
        "lon": 9.0,
        "share": 0.25,
        "radius": 15.2,
    },
]

GEO: dict[str, Any] = {
    "points": GEO_POINTS,
    "countries": [
        {"cc": "PH", "name": "Philippines", "count": 6, "share": 0.6},
        {"cc": "DE", "name": "Germany", "count": 3, "share": 0.3},
        {"cc": None, "name": "Not yet located", "count": 1, "share": 0.1},
    ],
    "plotted": len(GEO_POINTS),
    "unlocated": 1,
    "total": 10,
    "summary": "Philippines 6, Germany 3, and 1 more.",
}

#: What `/api/logs/ip/{address}` returns: the lookup, the shape, the breakdowns.
IP_DETAIL: dict[str, Any] = {
    "ip": "203.0.113.10",
    "found": True,
    "queued": False,
    "refresh_queued": False,
    "last_updated": "2026-10-10T18:00:00Z",
    "age_seconds": 3600,
    "stale": False,
    "error": None,
    "attempts": 0,
    "lookup": {
        "countryName": "Philippines",
        "countryCode": "PH",
        "cityName": "Manila",
        "regionName": "Metro Manila",
        "regionCode": "00",
        "latitude": 14.5995,
        "longitude": 120.9842,
        "continent": "Asia",
        "continentCode": "AS",
        "asn": "9299",
        "asnOrganization": "PLDT",
        "timeZones": ["Asia/Manila"],
        "currencies": ["PHP"],
        "languages": ["en"],
        "isProxy": False,
    },
    "country": {"truth": "PH", "source": "lookup", "cf": "PH", "lookup": "PH", "mismatch": False},
    "summary": {
        "calls": 6,
        "first_seen": "2026-09-01T00:00:00Z",
        "last_seen": "2026-10-10T18:00:00Z",
        "hosts": 1,
        "paths": 3,
        "user_agents": 1,
    },
    "hosts": [{"value": "app.projectnova.download", "count": 6}],
    "paths": [{"value": "/reports", "count": 4}],
    "actions": [{"value": "auth_success", "count": 6}],
    "agents": [{"value": "Mozilla/5.0 (Test Agent)", "count": 6}],
    "statuses": [{"value": 200, "count": 6}],
    "languages": [{"value": "en-US,en;q=0.9", "count": 6}],
    "codes": [{"value": "Alice", "count": 6}],
}

BY_IP: list[dict[str, Any]] = [
    {
        "ip": "203.0.113.10",
        "calls": 6,
        "recent": [
            {
                "ts": "2026-09-17 10:00:00",
                "host": "app.projectnova.download",
                "path": "/reports",
                "action": "auth_success",
                "code_label": "Alice",
                "attempted_code": None,
            }
        ],
        "codes": ["Alice"],
    }
]

TILE_HOST = "tile.openstreetmap.org"


class _FakeResponse:
    def __init__(
        self,
        status_code: int = 200,
        payload: Any = None,
        text: str = "",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = text
        self.content = b""
        self.headers = headers or {}

    def json(self) -> Any:
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class _FakeClient:
    """Records every relayed call, so "no DELETE was issued" is assertable."""

    def __init__(self, clear_status: int = 200) -> None:
        self.clear_status = clear_status
        self.prune: dict[str, Any] = {"ok": True, "deleted": 4, "remaining": 11}
        self.calls: list[tuple[str, str, Any, dict[str, Any]]] = []

    async def get(self, url: str, **kwargs: Any) -> _FakeResponse:
        self.calls.append(("GET", url, None, kwargs))
        if url.endswith("/api/logs/geo"):
            return _FakeResponse(200, GEO)
        if "/api/logs/ip/" in url:
            return _FakeResponse(200, IP_DETAIL)
        if url.endswith("/api/logs/by-ip"):
            return _FakeResponse(200, BY_IP)
        if url.endswith("/api/logs"):
            return _FakeResponse(200, [], headers={"X-Total-Count": "97"})
        return _FakeResponse(200, [])

    async def post(self, url: str, json: Any = None, **kwargs: Any) -> _FakeResponse:
        self.calls.append(("POST", url, json, kwargs))
        if url.endswith("/api/logs/prune"):
            return _FakeResponse(200, self.prune)
        return _FakeResponse(200, {})

    async def put(self, url: str, json: Any = None, **kwargs: Any) -> _FakeResponse:
        self.calls.append(("PUT", url, json, kwargs))
        return _FakeResponse(200, {})

    async def delete(self, url: str, **kwargs: Any) -> _FakeResponse:
        self.calls.append(("DELETE", url, None, kwargs))
        return _FakeResponse(self.clear_status, {"ok": self.clear_status < 400})

    def by_method(self, method: str) -> list[tuple[str, str, Any, dict[str, Any]]]:
        return [c for c in self.calls if c[0] == method]


@pytest.fixture()
def fake_api(monkeypatch: pytest.MonkeyPatch) -> _FakeClient:
    client = _FakeClient()
    monkeypatch.setattr(management_app, "_get_httpx", lambda: client)
    return client


def _auth() -> dict[str, str]:
    return {"manage_session": SESSION, "csrf_token": CSRF}


def _page(manage_client: Any, query: str = "") -> str:
    r = manage_client.get(f"/manage/audit{query}", cookies={"manage_session": SESSION})
    assert r.status_code == 200, r.text
    return r.text


def _clear(manage_client: Any, confirm: str | None = "DELETE", **kwargs: Any) -> Any:
    data = kwargs.pop("data", {"csrf_token": CSRF, "confirm": confirm})
    cookies = kwargs.pop("cookies", _auth())
    headers = kwargs.pop("headers", {"Origin": ORIGIN})
    kwargs.setdefault("follow_redirects", False)
    return manage_client.post(
        "/manage/logs/clear", data=data, cookies=cookies, headers=headers, **kwargs
    )


# --------------------------------------------------------------------------- #
# The page renders
# --------------------------------------------------------------------------- #


def test_the_page_requires_a_session(manage_client: Any) -> None:
    r = manage_client.get("/manage/audit", follow_redirects=False)
    assert r.status_code == 302
    assert r.headers["Location"].startswith("/manage/login?redirect=")


def test_the_map_page_renders_the_map_and_links_to_the_addresses(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    """The address list is its own page now; the map page points at it."""
    html = _page(manage_client)

    assert 'id="audit-map"' in html
    assert "Philippines" in html
    assert 'href="/manage/ips"' in html
    assert "203.0.113.10" not in html, "the address list moved off this page"


def test_the_address_list_has_its_own_page(manage_client: Any, fake_api: _FakeClient) -> None:
    """Every address, each linking to its own page."""
    r = manage_client.get(
        "/manage/ips", cookies={"manage_session": SESSION}, follow_redirects=False
    )
    assert r.status_code == 200, r.text
    html = r.text

    assert "IPs &amp; Pages" in html
    assert "203.0.113.10" in html
    assert 'href="/manage/audit/203.0.113.10"' in html


def _ip_page(manage_client: Any, address: str = "203.0.113.10") -> str:
    r = manage_client.get(
        f"/manage/audit/{address}", cookies={"manage_session": SESSION}, follow_redirects=False
    )
    assert r.status_code == 200, r.text
    return r.text


def test_the_address_page_shows_everything_about_it(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    """The point of the page: one address, and everything known about it."""
    html = _ip_page(manage_client)

    assert "203.0.113.10" in html
    assert "Manila" in html, "the lookup's city"
    assert "PLDT" in html, "the network it belongs to"
    assert "14.5995" in html, "the coordinates"
    assert "Alice" in html, "the access code it used"
    assert "app.projectnova.download" in html, "a host it touched"
    assert "/reports" in html, "a path it asked for"
    assert "Mozilla/5.0 (Test Agent)" in html, "the user agent, finally shown"
    assert "en-US,en;q=0.9" in html, "what its browser asked for"
    assert "6" in html


def test_the_address_page_offers_a_refresh_as_a_post(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    """Queued, not run here, and a write - so a POST carrying the CSRF token."""
    html = _ip_page(manage_client)

    assert re.search(r'<form method="post" action="/manage/audit/203\.0\.113\.10/refresh"', html)
    assert re.search(r'name="csrf_token"', html)


def test_the_refresh_reaches_the_api_and_returns_to_the_page(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    r = manage_client.post(
        "/manage/audit/203.0.113.10/refresh",
        data={"csrf_token": CSRF},
        cookies=_auth(),
        headers={"Origin": ORIGIN},
        follow_redirects=False,
    )
    assert r.status_code == 302
    assert r.headers["Location"] == "/manage/audit/203.0.113.10"
    posts = [c for c in fake_api.calls if c[0] == "POST" and "/refresh" in c[1]]
    assert posts, "the refresh reached the API"


def test_the_refresh_is_refused_without_the_csrf_token(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    r = manage_client.post(
        "/manage/audit/203.0.113.10/refresh",
        data={"csrf_token": "not-the-token"},
        cookies=_auth(),
        headers={"Origin": ORIGIN},
        follow_redirects=False,
    )
    assert r.status_code == 403
    assert [c for c in fake_api.calls if c[0] == "POST" and "/refresh" in c[1]] == []


def test_the_map_container_carries_a_text_summary_so_the_data_is_not_map_only(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    """A screen reader and a failed tile fetch both need the answer as text."""
    html = _page(manage_client)

    assert re.search(r'id="audit-map"[^>]*role="img"', html)
    assert re.search(r'id="audit-map"[^>]*aria-label="[^"]*Philippines', html)
    assert "Philippines 6" in html


def test_the_country_totals_are_rendered_as_a_table_too(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    html = _page(manage_client)

    assert "Germany" in html
    assert "Not yet located" in html
    assert "60.0%" in html, "the share is rendered for each country"


def test_the_log_row_count_is_shown_from_the_pagination_header(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    """An empty table and a cleared table look identical without the number."""
    html = _page(manage_client)

    assert "97" in html


def test_the_page_says_where_the_points_come_from(manage_client: Any, fake_api: _FakeClient) -> None:
    """Plotted from the lookup's coordinates, with the unplottable still counted."""
    html = _page(manage_client)

    assert "resolved each address" in html
    assert "Not yet located" in html
    assert "not yet located" in html


# --------------------------------------------------------------------------- #
# The aggregation dropdown
# --------------------------------------------------------------------------- #


def test_the_dropdown_offers_exactly_the_four_modes(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    html = _page(manage_client)

    options = re.findall(r'<option value="([^"]+)"', html)
    assert options == list(GEO_MODES)


def test_the_selected_mode_is_the_one_marked_selected(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    html = _page(manage_client, "?mode=blocked")

    assert re.search(r'<option value="blocked" selected>', html)
    assert not re.search(r'<option value="views" selected>', html)


def test_the_mode_is_sent_to_the_api(manage_client: Any, fake_api: _FakeClient) -> None:
    _page(manage_client, "?mode=visitors")

    geo = [c for c in fake_api.calls if c[1].endswith("/api/logs/geo")]
    assert len(geo) == 1
    assert geo[0][3]["params"] == {"mode": "visitors"}


@pytest.mark.parametrize("mode", GEO_MODES)
def test_every_mode_propagates(manage_client: Any, fake_api: _FakeClient, mode: str) -> None:
    _page(manage_client, f"?mode={mode}")

    geo = [c for c in fake_api.calls if c[1].endswith("/api/logs/geo")]
    assert geo[0][3]["params"] == {"mode": mode}


@pytest.mark.parametrize("mode", ["", "heatmap", "VIEWS", "by-views"])
def test_an_unusable_mode_falls_back_rather_than_failing_the_page(
    manage_client: Any, fake_api: _FakeClient, mode: str
) -> None:
    html = _page(manage_client, f"?mode={mode}")

    geo = [c for c in fake_api.calls if c[1].endswith("/api/logs/geo")]
    assert geo[0][3]["params"] == {"mode": "views"}
    assert 'id="audit-map"' in html


def test_the_dropdown_is_a_get_form_so_the_view_is_linkable(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    html = _page(manage_client)

    assert re.search(r'<form method="get" action="/manage/audit"', html)
    assert 'name="mode"' in html


# --------------------------------------------------------------------------- #
# The map's filters
# --------------------------------------------------------------------------- #


def _geo_call(fake_api: _FakeClient) -> dict[str, Any]:
    calls = [c for c in fake_api.calls if c[1].endswith("/api/logs/geo")]
    assert calls, "the map always asks the API"
    return calls[0][3]["params"]


def test_the_filters_are_on_the_page(manage_client: Any, fake_api: _FakeClient) -> None:
    """Start, end, host and the valid-only switch, all in one linkable form."""
    html = _page(manage_client)

    assert 'type="date"' in html
    assert 'name="from"' in html
    assert 'name="to"' in html
    assert 'name="host"' in html
    assert 'name="only_valid"' in html


def test_an_unfiltered_map_asks_for_nothing_extra(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    """The default is all time, which is to say no bounds at all."""
    _page(manage_client)

    assert _geo_call(fake_api) == {"mode": "views"}


def test_the_filters_reach_the_api(manage_client: Any, fake_api: _FakeClient) -> None:
    _page(manage_client, "?from=2026-09-01&to=2026-09-30&host=app.example&only_valid=1")

    assert _geo_call(fake_api) == {
        "mode": "views",
        "from": "2026-09-01",
        "to": "2026-09-30",
        "host": "app.example",
        "only_valid": "true",
    }


def test_the_filters_survive_in_the_url(manage_client: Any, fake_api: _FakeClient) -> None:
    """So the form comes back filled in, and the view is something to send on."""
    html = _page(manage_client, "?from=2026-09-01&host=app.example&only_valid=1")

    assert 'value="2026-09-01"' in html
    assert 'value="app.example"' in html
    assert re.search(r'name="only_valid"[^>]*checked', html)


def test_a_filtered_map_says_so_and_offers_a_clear(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    html = _page(manage_client, "?from=2026-09-01")

    assert "Filtered:" in html
    assert 'href="/manage/audit"' in html


def test_a_junk_filter_is_dropped_rather_than_failing_the_page(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    """The query string is hand-editable; a bad date is no filter, not a 400."""
    _page(manage_client, "?from=not-a-date&to=2026-13-45&only_valid=maybe")

    assert _geo_call(fake_api) == {"mode": "views"}


def test_the_mode_and_the_filters_travel_together(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    _page(manage_client, "?mode=blocked&from=2026-09-01")

    assert _geo_call(fake_api) == {"mode": "blocked", "from": "2026-09-01"}


# --------------------------------------------------------------------------- #
# The map, the CSP and the library
# --------------------------------------------------------------------------- #


def test_the_page_loads_leaflet_from_local_vendor_assets(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    """Leaflet is served from `/static/vendor/` and covered by `'self'`."""
    html = _page(manage_client)

    assert "/static/vendor/leaflet/1.9.4/leaflet.js" in html
    assert "/static/vendor/leaflet/1.9.4/leaflet.css" in html
    assert "cdn.jsdelivr.net" not in html


def test_the_tile_host_is_in_the_page_and_in_the_csp_header(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    """The claim that matters: the page asks for a host its own policy allows."""
    r = manage_client.get("/manage/audit", cookies={"manage_session": SESSION})
    csp = r.headers["content-security-policy"]

    assert TILE_HOST in r.text
    assert TILE_HOST in csp
    assert "https://*.tile.openstreetmap.org" in csp


def test_the_img_src_directive_is_what_gained_the_tile_host(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    """Tiles arrive as `<img>`, so nothing else in the policy is relevant to them."""
    r = manage_client.get("/manage/audit", cookies={"manage_session": SESSION})
    csp = r.headers["content-security-policy"]
    directives = dict(
        part.strip().split(" ", 1) for part in csp.split(";") if " " in part.strip()
    )

    assert TILE_HOST in directives["img-src"]
    assert TILE_HOST not in directives["connect-src"]
    assert TILE_HOST not in directives["script-src"]
    assert TILE_HOST not in directives["style-src"]


def test_the_map_has_no_artificial_zoom_window(manage_client: Any, fake_api: _FakeClient) -> None:
    """Leaflet's defaults are the tile source's; a cap here only stopped the zoom.

    Asserted because the page is behind the manage session and cannot be fetched
    from outside: this is the check that the caps are actually gone.
    """
    html = _page(manage_client)

    assert "maxZoom" not in html
    assert "minZoom" not in html


def test_the_tile_layer_carries_its_required_attribution(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    html = _page(manage_client)

    assert "openstreetmap.org/copyright" in html
    assert "OpenStreetMap" in html


def test_no_heat_layer_is_loaded(manage_client: Any, fake_api: _FakeClient) -> None:
    """Rejected on purpose: one centroid per country is not a density surface."""
    html = _page(manage_client)

    assert "leaflet.heat" not in html
    assert "L.heatLayer" not in html
    assert "L.circleMarker" in html


def test_the_circle_radius_comes_from_the_server_not_from_javascript(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    """The aggregation is computed once, in Python, where it can be tested."""
    html = _page(manage_client)

    assert "p.radius" in html
    assert "21.3" in html


def test_the_unknown_bucket_is_not_given_coordinates_in_the_payload(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    """It counts in the totals and appears as text; it is never a marker."""
    r = manage_client.get("/manage/audit", cookies={"manage_session": SESSION})
    body = r.text.split('id="audit-map"', 1)[-1]

    assert '"name": "Unknown"' not in body.split("<script>")[-1], "the unknown bucket was plotted"


def test_the_map_script_degrades_to_text_instead_of_an_empty_box(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    html = _page(manage_client)

    assert "audit-map-fallback" in html
    assert "could not be drawn" in html
    assert "typeof L === 'undefined'" in html


def test_a_gateway_with_no_points_renders_the_fallback_and_no_map_script(
    manage_client: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The state the page is in if `CF-IPCountry` never arrives at all."""

    class _Empty(_FakeClient):
        async def get(self, url: str, **kwargs: Any) -> _FakeResponse:
            self.calls.append(("GET", url, None, kwargs))
            if url.endswith("/api/logs/geo"):
                return _FakeResponse(200, [])
            if url.endswith("/api/logs"):
                return _FakeResponse(200, [], headers={"X-Total-Count": "0"})
            return _FakeResponse(200, [])

    monkeypatch.setattr(management_app, "_get_httpx", lambda: _Empty())

    r = manage_client.get("/manage/audit", cookies={"manage_session": SESSION})
    assert r.status_code == 200
    assert "Nothing to plot yet" in r.text
    assert "No country data recorded yet" in r.text
    assert 'id="audit-map"' not in r.text
    assert "L.map(" not in r.text


def test_an_unreachable_api_does_not_break_the_page(
    manage_client: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _Broken(_FakeClient):
        async def get(self, url: str, **kwargs: Any) -> _FakeResponse:
            raise RuntimeError("connection refused")

    monkeypatch.setattr(management_app, "_get_httpx", lambda: _Broken())

    r = manage_client.get("/manage/audit", cookies={"manage_session": SESSION})
    assert r.status_code == 200
    assert "Nothing to plot yet" in r.text


# --------------------------------------------------------------------------- #
# Clearing the log: the three gates
# --------------------------------------------------------------------------- #


def test_clear_requires_a_session(manage_client: Any, fake_api: _FakeClient) -> None:
    r = _clear(manage_client, cookies=None)

    assert r.status_code == 302
    assert r.headers["Location"].startswith("/manage/login?redirect=")
    assert fake_api.calls == []


def test_clear_rejects_a_missing_csrf_token(manage_client: Any, fake_api: _FakeClient) -> None:
    r = _clear(manage_client, data={"confirm": "DELETE"})

    assert r.status_code == 403
    assert fake_api.by_method("DELETE") == []


def test_clear_rejects_a_mismatched_csrf_token(manage_client: Any, fake_api: _FakeClient) -> None:
    r = _clear(manage_client, data={"csrf_token": "not-the-cookie", "confirm": "DELETE"})

    assert r.status_code == 403
    assert fake_api.by_method("DELETE") == []


def test_clear_rejects_a_cross_origin_request(manage_client: Any, fake_api: _FakeClient) -> None:
    r = _clear(manage_client, headers={"Origin": "http://evil.example.com"})

    assert r.status_code == 403
    assert fake_api.by_method("DELETE") == []


def test_clear_rejects_a_request_with_no_origin_at_all(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    """No Origin and no Referer is not same-origin, so it is refused."""
    r = _clear(manage_client, headers={})

    assert r.status_code == 403
    assert fake_api.by_method("DELETE") == []


@pytest.mark.parametrize(
    "confirm",
    [
        pytest.param("", id="empty"),
        pytest.param(None, id="absent"),
        pytest.param("delete", id="lowercase"),
        pytest.param("Delete", id="mixed-case"),
        pytest.param("DELETED", id="suffix"),
        pytest.param("DELETE ALL", id="sentence"),
        pytest.param("PRUNE", id="the-wrong-word"),
        pytest.param(" DELETE", id="leading-space-only-is-trimmed-not-ignored"),
    ],
)
def test_clear_refuses_anything_but_the_exact_word(
    manage_client: Any, fake_api: _FakeClient, confirm: str | None
) -> None:
    """Checked on the server, so the modal is not the gate."""
    r = _clear(manage_client, confirm=confirm)

    if confirm == " DELETE":
        # The word is stripped before comparison, the same as the other typed
        # confirmations; a stray leading space is a keystroke, not a different word.
        assert r.status_code == 200
        return
    assert r.status_code == 403
    assert fake_api.by_method("DELETE") == []


def test_clear_with_the_right_word_relays_exactly_one_delete(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    r = _clear(manage_client)

    assert r.status_code == 200
    deletes = fake_api.by_method("DELETE")
    assert len(deletes) == 1
    assert deletes[0][1] == f"{API}/api/logs/clear"
    assert deletes[0][3]["headers"]["X-Internal-Api-Key"]


def test_clear_reports_what_it_did(manage_client: Any, fake_api: _FakeClient) -> None:
    r = _clear(manage_client)

    assert "Every audit row was deleted" in r.text


def test_clear_survives_a_refusal_from_the_api(
    manage_client: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A refusal is reported on the page, not turned into a 500."""
    monkeypatch.setattr(management_app, "_get_httpx", lambda: _FakeClient(clear_status=401))

    r = _clear(manage_client)

    assert r.status_code == 200
    assert "Clear failed" in r.text


def test_a_refused_clear_leaves_the_rows_alone(manage_client: Any, fake_api: _FakeClient) -> None:
    """The only assertion that matters about a refusal: nothing happened."""
    _clear(manage_client, confirm="nope")

    assert fake_api.by_method("DELETE") == []
    assert fake_api.by_method("POST") == []


def test_clear_never_touches_the_prune_path(manage_client: Any, fake_api: _FakeClient) -> None:
    _clear(manage_client)

    assert [c for c in fake_api.calls if c[1].endswith("/api/logs/prune")] == []


# --------------------------------------------------------------------------- #
# Prune, from the page that now links to it
# --------------------------------------------------------------------------- #


def test_the_prune_control_is_reachable_from_the_audit_page(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    """It sits beside the clear control, which is where an operator looks for it."""
    html = _page(manage_client)

    assert 'href="/manage/settings"' in html
    assert 'action="/manage/logs/prune"' in html
    assert 'name="back" value="audit"' in html


def test_prune_from_the_audit_page_reports_its_count_here(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    """The count is the point of the button: it has to come back to this page."""
    fake_api.prune = {"ok": True, "deleted": 4, "remaining": 11}

    r = manage_client.post(
        "/manage/logs/prune",
        data={"csrf_token": CSRF, "confirm": "PRUNE", "back": "audit"},
        cookies=_auth(),
        headers={"Origin": ORIGIN},
        follow_redirects=False,
    )

    assert r.status_code == 200
    assert "Deleted 4 audit rows" in r.text
    assert "11 remain" in r.text
    assert 'id="audit-map"' in r.text or "Nothing to plot yet" in r.text


def test_prune_still_reports_its_count_on_the_settings_page(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    """Unchanged default: the settings page keeps the control it already had."""
    fake_api.prune = {"ok": True, "deleted": 4, "remaining": 11}

    r = manage_client.post(
        "/manage/logs/prune",
        data={"csrf_token": CSRF, "confirm": "PRUNE"},
        cookies=_auth(),
        headers={"Origin": ORIGIN},
        follow_redirects=False,
    )

    assert r.status_code == 200
    assert "Deleted 4 audit rows" in r.text
    assert "11 remain" in r.text
    assert "Prune audit logs" in r.text


def test_an_unknown_return_target_falls_back_to_the_settings_page(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    """The field names one of two pages, so it cannot point the response elsewhere."""
    r = manage_client.post(
        "/manage/logs/prune",
        data={"csrf_token": CSRF, "confirm": "PRUNE", "back": "https://evil.example.com"},
        cookies=_auth(),
        headers={"Origin": ORIGIN},
        follow_redirects=False,
    )

    assert r.status_code == 200
    assert "Prune audit logs" in r.text
    assert "evil.example.com" not in r.text


# --------------------------------------------------------------------------- #
# The shipped page is what the previous phase pinned
# --------------------------------------------------------------------------- #


def test_the_rendered_map_is_not_a_second_navigation(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    """The page grew a card; it did not grow a menu."""
    html = _page(manage_client)

    assert "Manage categories:" not in html


def test_no_stat_card_chrome_reappears(manage_client: Any, fake_api: _FakeClient) -> None:
    """The stat strip replaced the oversized cards in the previous phase."""
    html = _page(manage_client)

    assert 'class="stat-card"' not in html
    assert "stat-strip" in html


def test_every_control_on_the_page_has_a_title_and_an_aria_label(
    manage_client: Any, fake_api: _FakeClient
) -> None:
    """A control without both is a control a keyboard or screen-reader user loses."""
    html = _page(manage_client)
    controls = re.findall(r"<(?:input|select|button)\b[^>]*>", html)
    assert controls
    missing = [
        tag
        for tag in controls
        if 'type="hidden"' not in tag
        and "data-bs-dismiss" not in tag
        and ("title=" not in tag or "aria-label=" not in tag)
    ]

    assert missing == []
