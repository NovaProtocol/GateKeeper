"""The shape of ``caddy/Caddyfile``.

The gateway's Caddy is the wildcard ingress for the gated hosts. It answers the
health probe itself and sends everything else to the auth gateway. Documentation
is published on GitHub Pages, so the Caddyfile carries no documentation handler
or upstream.

These are text assertions against the Caddyfile rather than a live request: the
``docker`` CLI is not available in the test environment, and the failure modes
are clauses in a small config file that the assertions capture exactly.
"""

from __future__ import annotations

from pathlib import Path

CADDYFILE = Path(__file__).resolve().parent.parent / "caddy" / "Caddyfile"


def _src() -> str:
    return CADDYFILE.read_text()


def test_health_is_answered_locally() -> None:
    """The tunnel's health probe must not depend on the gate being up."""
    src = _src()

    assert "handle /health {" in src
    assert "respond" in src


def test_the_catch_all_proxies_through_the_gate() -> None:
    src = _src()

    catch_all = src.rindex("handle {")
    tail = src[catch_all:]
    assert "reverse_proxy gatekeeper_auth:8001" in tail


def test_the_caddyfile_has_no_documentation_handler() -> None:
    """Docs moved to GitHub Pages and no longer have a container here."""
    src = _src()

    assert "/documentation" not in src
    assert "gatekeeper_documentation" not in src
    assert "8005" not in src
