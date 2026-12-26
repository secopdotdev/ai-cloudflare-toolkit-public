# ruff: noqa: S101  (assert is the pytest assertion idiom — S101 is a test-file false positive)
"""Tests for `cft firewall digest` / `cft firewall ingest`.

Follows the mocking pattern established in `tests/test_cli_dns.py` and
`tests/test_cli_firewall_digest.py` -- `patch("urllib.request.urlopen")` with
`MagicMock` context-manager responses, `capsys` for stdout/stderr capture.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from cloudflare_toolkit.cli import firewall as cli_firewall
from cloudflare_toolkit.cli import main

# ── helpers ────────────────────────────────────────────────────────────────────

def _resp(payload: dict[str, Any]) -> MagicMock:
    """Build a context-manager-compatible urlopen mock response."""
    m = MagicMock()
    m.__enter__.return_value = m
    m.read.return_value = json.dumps(payload).encode()
    return m


_ZONE_RESP: dict[str, Any] = {"result": [{"id": "abc123zone"}]}

_EVENTS: list[dict[str, Any]] = [
    {
        "action": "block",
        "clientCountryName": "CN",
        "clientIP": "1.2.3.4",
        "clientRequestHTTPHost": "example.com",
        "clientRequestHTTPMethodName": "GET",
        "clientRequestPath": "/wp-admin/",
        "datetime": "2024-01-01T00:00:00Z",
        "rayName": "ray1",
        "ruleId": "managed:abc123",
        "source": "firewall_managed",
        "userAgent": "python-requests/2.28",
    },
    {
        "action": "block",
        "clientCountryName": "RU",
        "clientIP": "1.2.3.4",
        "clientRequestHTTPHost": "example.com",
        "clientRequestHTTPMethodName": "POST",
        "clientRequestPath": "/.env",
        "datetime": "2024-01-01T00:00:01Z",
        "rayName": "ray2",
        "ruleId": "managed:abc123",
        "source": "firewall_managed",
        "userAgent": "curl/7.81",
    },
]

_GQL_RESP: dict[str, Any] = {
    "data": {"viewer": {"zones": [{"firewallEventsAdaptive": _EVENTS}]}}
}
_EMPTY_GQL_RESP: dict[str, Any] = {
    "data": {"viewer": {"zones": [{"firewallEventsAdaptive": []}]}}
}
_ERROR_GQL_RESP: dict[str, Any] = {
    "errors": [{"message": "Unauthorized"}],
    "data": None,
}


def _two_call_side_effect(gql_data: dict[str, Any]) -> list[MagicMock]:
    """side_effect list for zone-GET then GraphQL-POST (resolve_zone_id + api_graphql)."""
    return [_resp(_ZONE_RESP), _resp(gql_data)]


def _digest_namespace(**overrides: Any) -> argparse.Namespace:  # noqa: ANN401
    defaults: dict[str, Any] = {
        "fqdn": "example.com",
        "hours": 23,
        "top": 10,
        "json": False,
        "token": "fake-token",  # noqa: S106
        "token_stdin": False,
        "store": "auto",
        "env_path": None,
        "dry_run": False,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


def _ingest_namespace(tmp_path: Path, **overrides: Any) -> argparse.Namespace:  # noqa: ANN401
    defaults: dict[str, Any] = {
        "fqdn": "example.com",
        "log_path": tmp_path / "events.log",
        "state_path": tmp_path / "state.json",
        "token": "fake-token",  # noqa: S106
        "token_stdin": False,
        "store": "auto",
        "env_path": None,
        "dry_run": False,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


# ── digest — happy path (table output) ──────────────────────────────────────────

def test_digest_prints_ranked_sections(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("urllib.request.urlopen", side_effect=_two_call_side_effect(_GQL_RESP)):
        rc = cli_firewall._cmd_digest(_digest_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 0
    out = capsys.readouterr().out
    assert "TOP ACTIONS" in out
    assert "TOP SOURCE IPs" in out
    assert "TOP RULES TRIGGERED" in out
    assert "TOP PATHS" in out
    assert "TOP COUNTRIES" in out
    assert "1.2.3.4" in out


# ── digest — --json flag ─────────────────────────────────────────────────────────

def test_digest_json_prints_one_line_per_event(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("urllib.request.urlopen", side_effect=_two_call_side_effect(_GQL_RESP)):
        rc = cli_firewall._cmd_digest(_digest_namespace(json=True))  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 0
    out = capsys.readouterr().out.strip()
    lines = out.splitlines()
    assert len(lines) == len(_EVENTS)
    for line in lines:
        parsed = json.loads(line)
        assert "clientIP" in parsed


# ── digest — no events ───────────────────────────────────────────────────────────

def test_digest_no_events_exits_ok(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("urllib.request.urlopen", side_effect=_two_call_side_effect(_EMPTY_GQL_RESP)):
        rc = cli_firewall._cmd_digest(_digest_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 0
    assert "No events" in capsys.readouterr().err


# ── digest — graphql error propagates as RuntimeError ────────────────────────────

def test_digest_graphql_error_raises_runtime_error() -> None:
    with (
        patch("urllib.request.urlopen", side_effect=_two_call_side_effect(_ERROR_GQL_RESP)),
        pytest.raises(RuntimeError),
    ):
        cli_firewall._cmd_digest(_digest_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001


# ── digest — hours clamping ───────────────────────────────────────────────────────

def test_digest_hours_above_max_clamped(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("urllib.request.urlopen", side_effect=_two_call_side_effect(_GQL_RESP)):
        rc = cli_firewall._cmd_digest(_digest_namespace(hours=30))  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 0
    err = capsys.readouterr().err
    assert "23" in err
    assert "clamped" in err.lower()


# ── digest — no token available ───────────────────────────────────────────────────

def test_digest_no_token_exits_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    args = _digest_namespace(token=None, store="process-env")
    with patch("urllib.request.urlopen") as mock_open:
        rc = cli_firewall._cmd_digest(args)  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 2
    mock_open.assert_not_called()
    assert "no token available" in capsys.readouterr().err


# ── digest — end-to-end dispatch through main() ───────────────────────────────────

def test_main_dispatches_firewall_digest_end_to_end(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("urllib.request.urlopen", side_effect=_two_call_side_effect(_GQL_RESP)):
        rc = main(["firewall", "digest", "--fqdn", "example.com", "--token", "fake-token"])  # noqa: S106
    assert rc == 0
    assert "TOP ACTIONS" in capsys.readouterr().out


# ── ingest — happy path ────────────────────────────────────────────────────────────

def test_ingest_appends_ndjson_and_prints_count(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with patch("urllib.request.urlopen", side_effect=_two_call_side_effect(_GQL_RESP)):
        rc = cli_firewall._cmd_ingest(_ingest_namespace(tmp_path))  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 0
    out = capsys.readouterr().out
    assert "Fetched 2 events" in out
    log_path = tmp_path / "events.log"
    assert log_path.exists()
    lines = log_path.read_text().strip().splitlines()
    # 2 events + 1 heartbeat line
    assert len(lines) == 3
    state_path = tmp_path / "state.json"
    assert state_path.exists()


def test_ingest_defaults_log_and_state_paths_under_dot_cloudflare() -> None:
    from cloudflare_toolkit.cli import _shared

    parser = _shared.make_std_parser(
        prog="cft", name_line="cft - test", what_when="test", examples=["cft x"]
    )
    top_subparsers = parser.add_subparsers(dest="noun", required=True)
    cli_firewall.register(top_subparsers)
    args = parser.parse_args(["firewall", "ingest", "--fqdn", "example.com"])
    assert args.log_path == Path.home() / ".cloudflare" / "firewall-events.log"
    assert args.state_path == Path.home() / ".cloudflare" / "firewall-state.json"


def test_ingest_no_token_exits_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    args = _ingest_namespace(tmp_path, token=None, store="process-env")
    with patch("urllib.request.urlopen") as mock_open:
        rc = cli_firewall._cmd_ingest(args)  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 2
    mock_open.assert_not_called()
    assert "no token available" in capsys.readouterr().err


# ── ingest — end-to-end dispatch through main() ───────────────────────────────────

def test_main_dispatches_firewall_ingest_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log_path = tmp_path / "events.log"
    state_path = tmp_path / "state.json"
    with patch("urllib.request.urlopen", side_effect=_two_call_side_effect(_GQL_RESP)):
        rc = main([
            "firewall", "ingest",
            "--fqdn", "example.com",
            "--log-path", str(log_path),
            "--state-path", str(state_path),
            "--token", "fake-token",  # noqa: S106
        ])
    assert rc == 0
    assert "Fetched 2 events" in capsys.readouterr().out
    assert log_path.exists()
