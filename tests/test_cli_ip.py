"""Tests for `cft ip freshness` -- cli/ip.py.

Follows the mocking pattern in `tests/test_cli_dns.py`
(`patch("urllib.request.urlopen")` with `MagicMock` context-manager responses,
`capsys` for stdout/stderr capture). Calls `cli.ip._cmd_freshness` directly
via a constructed `argparse.Namespace`, plus a subprocess check confirming
`cft ip freshness --help` carries no credential flags at all.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from cloudflare_toolkit.cli import ip as cli_ip
from cloudflare_toolkit.cli import main

REPO = Path(__file__).resolve().parents[1]
_SUBPROCESS_ENV = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(REPO / "src")}

# ── helpers ────────────────────────────────────────────────────────────────────


def _resp(payload: dict[str, Any]) -> MagicMock:
    m = MagicMock()
    m.__enter__.return_value = m
    m.read.return_value = json.dumps(payload).encode()
    return m


_LIVE_IPS: dict[str, Any] = {
    "success": True,
    "result": {
        "ipv4_cidrs": ["173.245.48.0/20", "103.21.244.0/22"],
        "ipv6_cidrs": ["2400:cb00::/32"],
        "etag": "etag-v2",
    },
}


def _freshness_namespace(snapshot: Path, **overrides: Any) -> argparse.Namespace:  # noqa: ANN401
    defaults: dict[str, Any] = {
        "snapshot": snapshot,
        "update": False,
        "json": False,
        "quiet": False,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


# ── first run (no snapshot) — stale ─────────────────────────────────────────────────


def test_freshness_first_run_is_stale(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    snapshot = tmp_path / "ip-snapshot.json"
    with patch("urllib.request.urlopen", return_value=_resp(_LIVE_IPS)):
        rc = cli_ip._cmd_freshness(_freshness_namespace(snapshot))  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 1
    out = capsys.readouterr().out
    assert "STALE" in out
    assert "first run" in out


# ── etag match — current ────────────────────────────────────────────────────────────


def test_freshness_etag_match_is_current(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    snapshot = tmp_path / "ip-snapshot.json"
    snapshot.write_text(
        json.dumps(
            {
                "fetched_at": "2026-01-01T00:00:00Z",
                "etag": "etag-v2",
                "ipv4_cidrs": ["173.245.48.0/20", "103.21.244.0/22"],
                "ipv6_cidrs": ["2400:cb00::/32"],
            }
        ),
        encoding="utf-8",
    )
    with patch("urllib.request.urlopen", return_value=_resp(_LIVE_IPS)):
        rc = cli_ip._cmd_freshness(_freshness_namespace(snapshot))  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 0
    out = capsys.readouterr().out
    assert "CURRENT" in out


# ── --update writes the snapshot file ──────────────────────────────────────────────


def test_freshness_update_writes_snapshot(tmp_path: Path) -> None:
    snapshot = tmp_path / "ip-snapshot.json"
    with patch("urllib.request.urlopen", return_value=_resp(_LIVE_IPS)):
        cli_ip._cmd_freshness(_freshness_namespace(snapshot, update=True))  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert snapshot.exists()
    written = json.loads(snapshot.read_text(encoding="utf-8"))
    assert written["etag"] == "etag-v2"
    assert written["ipv4_cidrs"] == ["173.245.48.0/20", "103.21.244.0/22"]


# ── --json output shape ───────────────────────────────────────────────────────────


def test_freshness_json_output_shape(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    snapshot = tmp_path / "ip-snapshot.json"
    with patch("urllib.request.urlopen", return_value=_resp(_LIVE_IPS)):
        rc = cli_ip._cmd_freshness(_freshness_namespace(snapshot, json=True))  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 1
    out = capsys.readouterr().out.strip()
    parsed = json.loads(out)
    assert parsed["status"] == "stale"
    assert "ipv4" in parsed
    assert "ipv6" in parsed


# ── --quiet suppresses output ─────────────────────────────────────────────────────


def test_freshness_quiet_suppresses_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    snapshot = tmp_path / "ip-snapshot.json"
    with patch("urllib.request.urlopen", return_value=_resp(_LIVE_IPS)):
        rc = cli_ip._cmd_freshness(_freshness_namespace(snapshot, quiet=True))  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 1
    assert capsys.readouterr().out == ""


# ── end-to-end dispatch through main() ────────────────────────────────────────────


def test_main_dispatches_ip_freshness_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    snapshot = tmp_path / "ip-snapshot.json"
    with patch("urllib.request.urlopen", return_value=_resp(_LIVE_IPS)):
        rc = main(["ip", "freshness", "--snapshot", str(snapshot)])
    assert rc == 1
    assert "STALE" in capsys.readouterr().out


# ── no credential flags at all ────────────────────────────────────────────────────


def test_ip_freshness_help_has_no_token_flags() -> None:
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "cloudflare_toolkit.cli", "ip", "freshness", "--help"],
        capture_output=True, text=True, cwd=REPO, timeout=60, env=_SUBPROCESS_ENV,
    )
    assert proc.returncode == 0
    assert proc.stdout.count("--token") == 0
    assert proc.stdout.count("--store") == 0
