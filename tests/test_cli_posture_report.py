# ruff: noqa: S101
"""End-to-end checks for `cft posture report`."""
from __future__ import annotations

import json
from io import StringIO
from typing import Any
from unittest.mock import MagicMock, patch

from cloudflare_toolkit import cli

# ---------------------------------------------------------------------------
# Mock helpers
# ---------------------------------------------------------------------------

def _resp(payload: dict[str, Any]) -> MagicMock:
    """Build a context-manager mock whose .read() returns JSON bytes."""
    m = MagicMock()
    m.__enter__.return_value.read.return_value = json.dumps(payload).encode()
    return m


def _zone_resp(zone_id: str, name: str) -> MagicMock:
    return _resp({"result": [{"id": zone_id, "name": name}]})


def _zone_empty() -> MagicMock:
    return _resp({"result": []})


def _setting(key: str, value: str) -> MagicMock:
    return _resp({"result": {"id": key, "value": value}})


def _hsts_setting(
    enabled: bool = True,
    max_age: int = 15552000,
    include_subdomains: bool = True,
    nosniff: bool = True,
    preload: bool = False,
) -> MagicMock:
    return _resp({
        "result": {
            "id": "security_header",
            "value": {
                "strict_transport_security": {
                    "enabled": enabled,
                    "max_age": max_age,
                    "include_subdomains": include_subdomains,
                    "nosniff": nosniff,
                    "preload": preload,
                }
            },
        }
    })


def _ideal_zone_sides(zone_id: str, name: str) -> list[MagicMock]:
    """6 urlopen calls for a zone with all ideal settings."""
    return [
        _zone_resp(zone_id, name),
        _setting("ssl", "strict"),
        _setting("min_tls_version", "1.2"),
        _setting("always_use_https", "on"),
        _setting("waf", "on"),
        _hsts_setting(),
    ]


def _call_main(argv: list[str]) -> int:
    return cli.main(["posture", "report", *argv])


# ---------------------------------------------------------------------------
# Test 1: Happy path — all ideal settings, exit 0, score 5/5
# ---------------------------------------------------------------------------

def test_happy_path_exit_0() -> None:
    sides = _ideal_zone_sides("abc123", "example.com")

    with patch("urllib.request.urlopen", side_effect=sides):
        captured = StringIO()
        with patch("sys.stdout", captured):
            rc = _call_main(["--fqdn", "example.com", "--token", "tok123"])

    assert rc == 0
    out = captured.getvalue()
    assert "Score: 5/5" in out
    assert "✗ FAIL" not in out
    assert "✓ OK" in out


# ---------------------------------------------------------------------------
# Test 2: WAF off + TLS 1.0 → exit 1, correct FAIL labels
# ---------------------------------------------------------------------------

def test_waf_off_tls10_exit_1() -> None:
    sides = [
        _zone_resp("abc123", "example.com"),
        _setting("ssl", "strict"),
        _setting("min_tls_version", "1.0"),   # FAIL
        _setting("always_use_https", "on"),
        _setting("waf", "off"),               # FAIL
        _hsts_setting(),
    ]

    with patch("urllib.request.urlopen", side_effect=sides):
        captured = StringIO()
        with patch("sys.stdout", captured):
            rc = _call_main(["--fqdn", "example.com", "--token", "tok123"])

    assert rc == 1
    out = captured.getvalue()
    assert out.count("✗ FAIL") == 2
    assert "1.0" in out
    assert "off" in out


# ---------------------------------------------------------------------------
# Test 3: SSL "full" → WARN (not FAIL), exit 0
# ---------------------------------------------------------------------------

def test_ssl_full_is_warn_not_fail() -> None:
    sides = [
        _zone_resp("abc123", "example.com"),
        _setting("ssl", "full"),              # WARN
        _setting("min_tls_version", "1.2"),
        _setting("always_use_https", "on"),
        _setting("waf", "on"),
        _hsts_setting(),
    ]

    with patch("urllib.request.urlopen", side_effect=sides):
        captured = StringIO()
        with patch("sys.stdout", captured):
            rc = _call_main(["--fqdn", "example.com", "--token", "tok123"])

    assert rc == 0
    out = captured.getvalue()
    assert "⚠ WARN" in out
    assert "✗ FAIL" not in out
    assert "Score: 4/5" in out


# ---------------------------------------------------------------------------
# Test 4: --json flag → valid JSON with "checks" key
# ---------------------------------------------------------------------------

def test_json_output() -> None:
    sides = _ideal_zone_sides("abc123", "example.com")

    with patch("urllib.request.urlopen", side_effect=sides):
        captured = StringIO()
        with patch("sys.stdout", captured):
            rc = _call_main(["--fqdn", "example.com", "--token", "tok123", "--json"])

    assert rc == 0
    obj: dict[str, Any] = json.loads(captured.getvalue())
    assert "checks" in obj
    assert obj["zone"] == "example.com"
    assert obj["zone_id"] == "abc123"
    assert obj["score"] == 5
    assert obj["total"] == 5
    assert "ssl" in obj["checks"]
    assert "hsts" in obj["checks"]


# ---------------------------------------------------------------------------
# Test 5: Zone not found → reported, the run continues, exit 1
# ---------------------------------------------------------------------------

def test_zone_not_found_continues() -> None:
    sides = [
        _zone_empty(),   # resolve for unknown.example — not found
    ]

    err_captured = StringIO()
    out_captured = StringIO()
    with patch("urllib.request.urlopen", side_effect=sides):
        with patch("sys.stdout", out_captured), patch("sys.stderr", err_captured):
            rc = _call_main(["--fqdn", "unknown.example", "--token", "tok123"])

    assert rc == 1
    assert "unknown.example" in err_captured.getvalue()


def test_repeated_fqdn_flag_checks_every_zone() -> None:
    sides = [
        *_ideal_zone_sides("abc123", "example.com"),
        *_ideal_zone_sides("xyz789", "example.net"),
    ]

    with patch("urllib.request.urlopen", side_effect=sides):
        captured = StringIO()
        with patch("sys.stdout", captured):
            rc = _call_main(["--fqdn", "example.com", "--fqdn", "example.net", "--token", "tok123"])

    assert rc == 0
    assert captured.getvalue().count("Score:") == 2


# ---------------------------------------------------------------------------
# Test 6: Two FQDNs — both processed, output contains both zone names
# ---------------------------------------------------------------------------

def test_two_fqdns_both_processed() -> None:
    sides = [
        *_ideal_zone_sides("abc123", "example.com"),    # 6 calls
        *_ideal_zone_sides("xyz789", "example.net"),      # 6 calls
    ]

    with patch("urllib.request.urlopen", side_effect=sides):
        captured = StringIO()
        with patch("sys.stdout", captured):
            rc = _call_main(["--fqdn", "example.com", "example.net", "--token", "tok123"])

    assert rc == 0
    out = captured.getvalue()
    assert "example.com" in out
    assert "example.net" in out
    assert out.count("Score:") == 2
