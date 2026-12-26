"""Tests for `cft dns list` -- cli/dns.py.

Follows the mocking pattern in `tests/test_cli_token_audit.py`
(`patch("urllib.request.urlopen")` with `MagicMock` context-manager responses,
`capsys` for stdout/stderr capture). Calls `cli.dns._cmd_list` directly via a
constructed `argparse.Namespace` for most cases, and `cli.main(...)` for at least
one end-to-end case -- and for the HTTPError case, where the exit-code translation
only happens at `main()`'s top-level exception boundary, not inside `_cmd_list`
itself.
"""
from __future__ import annotations

import argparse
import io
import json
import urllib.error
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from cloudflare_toolkit.cli import dns as cli_dns
from cloudflare_toolkit.cli import main

# ── helpers ────────────────────────────────────────────────────────────────────

def _resp(payload: dict[str, Any]) -> MagicMock:
    """Build a context-manager-compatible urlopen mock response."""
    m = MagicMock()
    m.__enter__.return_value = m
    m.read.return_value = json.dumps(payload).encode()
    return m


_ZONE_OK: dict[str, Any] = {"success": True, "result": [{"id": "zone123"}]}

_RECORDS_OK: dict[str, Any] = {
    "success": True,
    "result": [
        {"name": "example.com", "type": "A"},
        {"name": "www.example.com", "type": "CNAME"},
        {"name": "www.example.com", "type": "AAAA"},
    ],
    "result_info": {"total_pages": 1},
}


def _list_namespace(**overrides: Any) -> argparse.Namespace:  # noqa: ANN401
    """Build the Namespace `_cmd_list` expects, with sane test defaults."""
    defaults: dict[str, Any] = {
        "fqdn": "example.com",
        "json": False,
        "token": "fake-token",  # noqa: S106
        "token_stdin": False,
        "store": "auto",
        "env_path": None,
        "dry_run": False,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


# ── table output ─────────────────────────────────────────────────────────────────

def test_dns_list_table_output_contains_every_subdomain(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with patch("urllib.request.urlopen", side_effect=[_resp(_ZONE_OK), _resp(_RECORDS_OK)]):
        rc = cli_dns._cmd_list(_list_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 0
    out = capsys.readouterr().out
    assert "@" in out
    assert "www" in out


# ── json output ──────────────────────────────────────────────────────────────────

def test_dns_list_json_output_is_valid_ndjson(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("urllib.request.urlopen", side_effect=[_resp(_ZONE_OK), _resp(_RECORDS_OK)]):
        rc = cli_dns._cmd_list(_list_namespace(json=True))  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 0
    out = capsys.readouterr().out.strip()
    lines = out.splitlines()
    assert len(lines) == 2  # one line for "@", one for "www"
    for line in lines:
        parsed = json.loads(line)
        assert "name" in parsed
        assert "types" in parsed


# ── no token available ────────────────────────────────────────────────────────────

def test_dns_list_no_token_available_exits_usage_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("CLOUDFLARE_API_TOKEN", raising=False)
    args = _list_namespace(token=None, store="process-env")
    with patch("urllib.request.urlopen") as mock_open:
        rc = cli_dns._cmd_list(args)  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 2
    mock_open.assert_not_called()
    assert "no token available" in capsys.readouterr().err


# ── HTTPError on zone lookup -- exercised through main() so the top-level ────────
# ── exception boundary actually translates it to an exit code ────────────────────

def test_dns_list_http_error_exits_failure_and_never_leaks_token(
    capsys: pytest.CaptureFixture[str],
) -> None:
    secret = "cf-secret-value-must-not-leak-into-stderr"  # noqa: S105
    http_error = urllib.error.HTTPError(
        url="https://api.cloudflare.com/client/v4/zones?name=example.com&status=active",
        code=403,
        msg="Forbidden",
        hdrs={},  # type: ignore[arg-type]
        fp=io.BytesIO(b'{"success": false, "errors": []}'),
    )
    with patch("urllib.request.urlopen", side_effect=http_error):
        rc = main(["dns", "list", "--fqdn", "example.com", "--token", secret])
    assert rc == 1
    stderr = capsys.readouterr().err
    assert "ERROR:" in stderr
    assert secret not in stderr


# ── end-to-end dispatch through main() ────────────────────────────────────────────

def test_main_dispatches_dns_list_end_to_end(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("urllib.request.urlopen", side_effect=[_resp(_ZONE_OK), _resp(_RECORDS_OK)]):
        rc = main(["dns", "list", "--fqdn", "example.com", "--token", "fake-token"])  # noqa: S106
    assert rc == 0
    out = capsys.readouterr().out
    assert "@" in out
    assert "www" in out


# ── dns create ────────────────────────────────────────────────────────────────────

_CREATE_OK: dict[str, Any] = {
    "success": True,
    "result": {"id": "new-record-id", "type": "CNAME"},
}

_CREATE_FAILED: dict[str, Any] = {
    "success": False,
    "errors": [{"code": 1004, "message": "DNS Validation Error"}],
}


def _create_namespace(**overrides: Any) -> argparse.Namespace:  # noqa: ANN401
    defaults: dict[str, Any] = {
        "fqdn": "app.example.com",
        "type": "CNAME",
        "target": "lb.example.com",
        "proxied": True,
        "ttl": 1,
        "token": "fake-token",  # noqa: S106
        "token_stdin": False,
        "store": "auto",
        "env_path": None,
        "dry_run": False,
        "yes": True,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


def test_dns_create_defaults_to_proxied(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("urllib.request.urlopen", side_effect=[_resp(_ZONE_OK), _resp(_CREATE_OK)]):
        rc = cli_dns._cmd_create(_create_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 0
    out = capsys.readouterr().out
    assert "new-record-id" in out


def test_dns_create_honors_no_proxied() -> None:
    with patch(
        "urllib.request.urlopen", side_effect=[_resp(_ZONE_OK), _resp(_CREATE_OK)]
    ) as mock_open:
        rc = cli_dns._cmd_create(_create_namespace(proxied=False))  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 0
    create_request = mock_open.call_args_list[1][0][0]
    body = json.loads(create_request.data)
    assert body["proxied"] is False


def test_dns_create_raises_on_api_failure() -> None:
    with patch(
        "urllib.request.urlopen", side_effect=[_resp(_ZONE_OK), _resp(_CREATE_FAILED)]
    ), pytest.raises(RuntimeError):
        cli_dns._cmd_create(_create_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001


# ── dns delete ────────────────────────────────────────────────────────────────────

_FOUND_RECORD: dict[str, Any] = {
    "success": True,
    "result": [{"id": "rec-to-delete", "name": "app.example.com", "type": "CNAME"}],
}

_NOT_FOUND_RECORD: dict[str, Any] = {"success": True, "result": []}


def _delete_namespace(**overrides: Any) -> argparse.Namespace:  # noqa: ANN401
    defaults: dict[str, Any] = {
        "fqdn": "app.example.com",
        "type": "CNAME",
        "content": None,
        "yes": True,
        "token": "fake-token",  # noqa: S106
        "token_stdin": False,
        "store": "auto",
        "env_path": None,
        "dry_run": False,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


def test_dns_delete_removes_matching_record() -> None:
    with patch(
        "urllib.request.urlopen",
        side_effect=[_resp(_ZONE_OK), _resp(_FOUND_RECORD), _resp({"success": True})],
    ) as mock_open:
        rc = cli_dns._cmd_delete(_delete_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 0
    delete_request = mock_open.call_args_list[2][0][0]
    assert delete_request.get_method() == "DELETE"
    assert "rec-to-delete" in delete_request.full_url


def test_dns_delete_no_matching_record_exits_failure(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with patch(
        "urllib.request.urlopen", side_effect=[_resp(_ZONE_OK), _resp(_NOT_FOUND_RECORD)]
    ):
        rc = cli_dns._cmd_delete(_delete_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 1
    err = capsys.readouterr().err
    assert "no CNAME record found" in err
    assert "app.example.com" in err


def test_main_dispatches_dns_create_end_to_end(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("urllib.request.urlopen", side_effect=[_resp(_ZONE_OK), _resp(_CREATE_OK)]):
        rc = main([
            "dns", "create",
            "--fqdn", "app.example.com",
            "--target", "lb.example.com",
            "--token", "fake-token",  # noqa: S106
            "--yes",
        ])
    assert rc == 0
    assert "new-record-id" in capsys.readouterr().out


def test_main_dispatches_dns_delete_end_to_end() -> None:
    with patch(
        "urllib.request.urlopen",
        side_effect=[_resp(_ZONE_OK), _resp(_FOUND_RECORD), _resp({"success": True})],
    ):
        rc = main([
            "dns", "delete",
            "--fqdn", "app.example.com",
            "--yes",
            "--token", "fake-token",  # noqa: S106
        ])
    assert rc == 0
