"""Tests for `cft posture report` -- cli/posture.py.

Follows the mocking pattern in `tests/test_cli_dns.py`
(`patch("urllib.request.urlopen")` with `MagicMock` context-manager responses,
`capsys` for stdout/stderr capture). Calls `cli.posture._cmd_report` directly
via a constructed `argparse.Namespace` for most cases, and `cli.main(...)`
for one end-to-end dispatch case.
"""
from __future__ import annotations

import argparse
import json
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from cloudflare_toolkit.cli import main
from cloudflare_toolkit.cli import posture as cli_posture

# ── helpers ────────────────────────────────────────────────────────────────────


def _resp(payload: dict[str, Any]) -> MagicMock:
    m = MagicMock()
    m.__enter__.return_value = m
    m.read.return_value = json.dumps(payload).encode()
    return m


_ZONE_OK: dict[str, Any] = {"success": True, "result": [{"id": "zone123"}]}

_SSL_STRICT: dict[str, Any] = {"success": True, "result": {"value": "strict"}}
_TLS_12: dict[str, Any] = {"success": True, "result": {"value": "1.2"}}
_HTTPS_ON: dict[str, Any] = {"success": True, "result": {"value": "on"}}
_WAF_ON: dict[str, Any] = {"success": True, "result": {"value": "on"}}
_HSTS_TARGET_OK: dict[str, Any] = {
    "success": True,
    "result": {
        "value": {
            "strict_transport_security": {
                "enabled": True,
                "max_age": 15552000,
                "include_subdomains": True,
                "nosniff": True,
                "preload": False,
            }
        }
    },
}

_SSL_FULL: dict[str, Any] = {"success": True, "result": {"value": "full"}}
_HTTPS_OFF: dict[str, Any] = {"success": True, "result": {"value": "off"}}
_HSTS_NOT_CONFIGURED: dict[str, Any] = {
    "success": True,
    "result": {"value": {"strict_transport_security": {}}},
}


def _all_pass_responses() -> list[MagicMock]:
    return [
        _resp(_ZONE_OK),
        _resp(_SSL_STRICT),
        _resp(_TLS_12),
        _resp(_HTTPS_ON),
        _resp(_WAF_ON),
        _resp(_HSTS_TARGET_OK),
    ]


def _report_namespace(**overrides: Any) -> argparse.Namespace:  # noqa: ANN401
    defaults: dict[str, Any] = {
        "fqdn": ["example.com"],
        "json": False,
        "token": "fake-token",  # noqa: S106
        "token_stdin": False,
        "store": "auto",
        "env_path": None,
        "dry_run": False,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


# ── all-pass case ────────────────────────────────────────────────────────────────


def test_posture_report_all_pass_exits_ok(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("urllib.request.urlopen", side_effect=_all_pass_responses()):
        rc = cli_posture._cmd_report(_report_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 0
    out = capsys.readouterr().out
    assert "Zone: example.com" in out
    assert "Score: 5/5" in out


# ── any-fail case ────────────────────────────────────────────────────────────────


def test_posture_report_any_fail_exits_failure(capsys: pytest.CaptureFixture[str]) -> None:
    responses = [
        _resp(_ZONE_OK),
        _resp(_SSL_FULL),
        _resp(_TLS_12),
        _resp(_HTTPS_OFF),
        _resp(_WAF_ON),
        _resp(_HSTS_NOT_CONFIGURED),
    ]
    with patch("urllib.request.urlopen", side_effect=responses):
        rc = cli_posture._cmd_report(_report_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 1
    out = capsys.readouterr().out
    assert "FAIL" in out
    assert "WARN" in out


# ── --json output shape ───────────────────────────────────────────────────────────


def test_posture_report_json_output_shape(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("urllib.request.urlopen", side_effect=_all_pass_responses()):
        rc = cli_posture._cmd_report(_report_namespace(json=True))  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 0
    out = capsys.readouterr().out.strip()
    parsed = json.loads(out)
    assert parsed["zone"] == "example.com"
    assert parsed["zone_id"] == "zone123"
    assert parsed["score"] == 5
    assert parsed["total"] == 5
    assert set(parsed["checks"]) == {"ssl", "min_tls_version", "always_use_https", "waf", "hsts"}


# ── multi-zone ──────────────────────────────────────────────────────────────────────


def test_posture_report_multi_zone_checks_every_fqdn(capsys: pytest.CaptureFixture[str]) -> None:
    responses = _all_pass_responses() + _all_pass_responses()
    with patch("urllib.request.urlopen", side_effect=responses):
        rc = cli_posture._cmd_report(  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
            _report_namespace(fqdn=["a.com", "b.com"])
        )
    assert rc == 0
    out = capsys.readouterr().out
    assert "Zone: a.com" in out
    assert "Zone: b.com" in out


# ── no token available ────────────────────────────────────────────────────────────


def test_posture_report_no_token_available_exits_usage_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("CLOUDFLARE_API_TOKEN", raising=False)
    args = _report_namespace(token=None, store="process-env")
    with patch("urllib.request.urlopen") as mock_open:
        rc = cli_posture._cmd_report(args)  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 2
    mock_open.assert_not_called()
    assert "no token available" in capsys.readouterr().err


# ── end-to-end dispatch through main() ────────────────────────────────────────────


def test_main_dispatches_posture_report_end_to_end(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("urllib.request.urlopen", side_effect=_all_pass_responses()):
        rc = main(["posture", "report", "--fqdn", "example.com", "--token", "fake-token"])  # noqa: S106
    assert rc == 0
    out = capsys.readouterr().out
    assert "Zone: example.com" in out


# ── unknown zone / repeated --fqdn ────────────────────────────────────────────────

_ZONE_NONE: dict[str, Any] = {"success": True, "result": []}


def test_posture_report_unfound_zone_exits_failure(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("urllib.request.urlopen", side_effect=[_resp(_ZONE_NONE)]):
        rc = cli_posture._cmd_report(  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
            _report_namespace(fqdn=["typo.example"])
        )
    assert rc == 1
    assert "typo.example" in capsys.readouterr().err


def test_posture_report_unfound_zone_fails_after_a_good_one(
    capsys: pytest.CaptureFixture[str],
) -> None:
    responses = [_resp(_ZONE_NONE), *_all_pass_responses()]
    with patch("urllib.request.urlopen", side_effect=responses):
        rc = cli_posture._cmd_report(  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
            _report_namespace(fqdn=["typo.example", "b.com"])
        )
    assert rc == 1
    assert "Zone: b.com" in capsys.readouterr().out


def test_posture_report_repeated_fqdn_flag_checks_every_zone(
    capsys: pytest.CaptureFixture[str],
) -> None:
    responses = _all_pass_responses() + _all_pass_responses()
    with patch("urllib.request.urlopen", side_effect=responses):
        rc = main(
            ["posture", "report", "--fqdn", "a.com", "--fqdn", "b.com", "--token", "fake-token"]
        )
    assert rc == 0
    out = capsys.readouterr().out
    assert "Zone: a.com" in out
    assert "Zone: b.com" in out
