"""Tests for `cft certmanager preflight` -- cli/certmanager.py.

Follows the mocking pattern in `tests/test_cli_dns.py`
(`patch("urllib.request.urlopen")` with `MagicMock` context-manager responses,
`capsys` for stdout/stderr capture). Calls `cli.certmanager._cmd_preflight`
directly via a constructed `argparse.Namespace` for most cases, and
`cli.main(...)` for one end-to-end dispatch case.
"""
from __future__ import annotations

import argparse
import json
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from cloudflare_toolkit.cli import certmanager as cli_certmanager
from cloudflare_toolkit.cli import main

# ── helpers ────────────────────────────────────────────────────────────────────


def _resp(payload: dict[str, Any]) -> MagicMock:
    m = MagicMock()
    m.__enter__.return_value = m
    m.read.return_value = json.dumps(payload).encode()
    return m


_TOKEN_VALID: dict[str, Any] = {
    "success": True,
    "result": {"id": "token-id-1", "status": "active"},
}
_TOKEN_INVALID: dict[str, Any] = {
    "success": True,
    "result": {"status": "expired"},
}
_ZONE_OK: dict[str, Any] = {
    "success": True,
    "result": [{"id": "zone123", "paused": False}],
}
_ZONE_NOT_FOUND: dict[str, Any] = {"success": True, "result": []}
_TOKEN_POLICIES_DNS_WRITE: dict[str, Any] = {
    "success": True,
    "result": {
        "policies": [{"permission_groups": [{"name": "DNS Write"}]}],
    },
}
_NO_A_RECORDS: dict[str, Any] = {"success": True, "result": []}


def _preflight_namespace(**overrides: Any) -> argparse.Namespace:  # noqa: ANN401
    defaults: dict[str, Any] = {
        "fqdn": "example.com",
        "write_probe": False,
        "account_id": None,
        "json": False,
        "token": "fake-token",  # noqa: S106
        "token_stdin": False,
        "store": "auto",
        "env_path": None,
        "dry_run": False,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


# ── token invalid — short-circuits ─────────────────────────────────────────────────


def test_preflight_token_invalid_short_circuits(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("urllib.request.urlopen", side_effect=[_resp(_TOKEN_INVALID)]) as mock_open:
        rc = cli_certmanager._cmd_preflight(_preflight_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 1
    assert mock_open.call_count == 1
    out = capsys.readouterr().out
    assert "FAIL" in out
    assert "Overall: FAIL" in out


# ── zone not found — short-circuits ─────────────────────────────────────────────────


def test_preflight_zone_not_found_short_circuits(capsys: pytest.CaptureFixture[str]) -> None:
    responses = [_resp(_TOKEN_VALID), _resp(_ZONE_NOT_FOUND)]
    with patch("urllib.request.urlopen", side_effect=responses) as mock_open:
        rc = cli_certmanager._cmd_preflight(_preflight_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 1
    assert mock_open.call_count == 2
    out = capsys.readouterr().out
    assert "Zone exists" in out
    assert "FAIL" in out


# ── all-pass case ────────────────────────────────────────────────────────────────


def test_preflight_all_pass_exits_ok(capsys: pytest.CaptureFixture[str]) -> None:
    responses = [
        _resp(_TOKEN_VALID),
        _resp(_ZONE_OK),
        _resp(_TOKEN_POLICIES_DNS_WRITE),
        _resp(_NO_A_RECORDS),
    ]
    with patch("urllib.request.urlopen", side_effect=responses):
        rc = cli_certmanager._cmd_preflight(_preflight_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 0
    out = capsys.readouterr().out
    assert "Overall: PASS" in out


# ── --write-probe: create+delete ───────────────────────────────────────────────────


def test_preflight_write_probe_creates_and_deletes(capsys: pytest.CaptureFixture[str]) -> None:
    responses = [
        _resp(_TOKEN_VALID),
        _resp(_ZONE_OK),
        _resp(_TOKEN_POLICIES_DNS_WRITE),
        _resp(_NO_A_RECORDS),
        _resp({"success": True, "result": {"id": "probe-record-id"}}),
        _resp({"success": True}),
    ]
    with patch("urllib.request.urlopen", side_effect=responses) as mock_open:
        rc = cli_certmanager._cmd_preflight(  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
            _preflight_namespace(write_probe=True)
        )
    assert rc == 0
    delete_request = mock_open.call_args_list[5][0][0]
    assert delete_request.get_method() == "DELETE"
    out = capsys.readouterr().out
    assert "Write access verified" in out
    assert "Overall: PASS" in out


# ── --json output shape ───────────────────────────────────────────────────────────


def test_preflight_json_output_shape(capsys: pytest.CaptureFixture[str]) -> None:
    responses = [
        _resp(_TOKEN_VALID),
        _resp(_ZONE_OK),
        _resp(_TOKEN_POLICIES_DNS_WRITE),
        _resp(_NO_A_RECORDS),
    ]
    with patch("urllib.request.urlopen", side_effect=responses):
        rc = cli_certmanager._cmd_preflight(_preflight_namespace(json=True))  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 0
    out = capsys.readouterr().out.strip()
    parsed = json.loads(out)
    assert parsed["fqdn"] == "example.com"
    assert parsed["overall"] == "PASS"
    assert isinstance(parsed["checks"], list)
    assert all({"name", "status", "detail"} <= set(c) for c in parsed["checks"])


# ── no token available ────────────────────────────────────────────────────────────


def test_preflight_no_token_available_exits_usage_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("CLOUDFLARE_API_TOKEN", raising=False)
    args = _preflight_namespace(token=None, store="process-env")
    with patch("urllib.request.urlopen") as mock_open:
        rc = cli_certmanager._cmd_preflight(args)  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 2
    mock_open.assert_not_called()
    assert "no token available" in capsys.readouterr().err


# ── end-to-end dispatch through main() ────────────────────────────────────────────


def test_main_dispatches_certmanager_preflight_end_to_end(
    capsys: pytest.CaptureFixture[str],
) -> None:
    responses = [
        _resp(_TOKEN_VALID),
        _resp(_ZONE_OK),
        _resp(_TOKEN_POLICIES_DNS_WRITE),
        _resp(_NO_A_RECORDS),
    ]
    with patch("urllib.request.urlopen", side_effect=responses):
        rc = main(
            ["certmanager", "preflight", "--fqdn", "example.com", "--token", "fake-token"]  # noqa: S106
        )
    assert rc == 0
    assert "Overall: PASS" in capsys.readouterr().out
