# ruff: noqa: S101
"""Range-diff behaviour of `cft ip freshness`: new and removed ranges, --quiet, network errors.

urllib.request.urlopen is patched, so all tests run offline.
"""
from __future__ import annotations

import json
import urllib.error
from collections.abc import Mapping
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from cloudflare_toolkit import cli


def main(argv: list[str]) -> int:
    return cli.main(["ip", "freshness", *argv])


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_LIVE_IPV4 = ["103.21.244.0/22", "103.22.200.0/22", "198.41.128.0/17"]
_LIVE_IPV6 = ["2400:cb00::/32", "2606:4700::/32"]
_LIVE_ETAG = "etag-live-abc"

_LIVE_RESPONSE = {
    "success": True,
    "result": {
        "ipv4_cidrs": _LIVE_IPV4,
        "ipv6_cidrs": _LIVE_IPV6,
        "etag": _LIVE_ETAG,
    },
}


def _mock_urlopen(payload: Mapping[str, object]) -> MagicMock:
    """Return a mock for urllib.request.urlopen that yields *payload* as JSON bytes."""
    resp = MagicMock()
    resp.read.return_value = json.dumps(payload).encode()
    resp.__enter__ = MagicMock(return_value=resp)
    resp.__exit__ = MagicMock(return_value=False)
    m = MagicMock(return_value=resp)
    return m


def _write_snapshot(path: Path, ipv4: list[str], ipv6: list[str], etag: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    snapshot = {
        "fetched_at": "2026-06-13T06:00:00Z",
        "etag": etag,
        "ipv4_cidrs": ipv4,
        "ipv6_cidrs": ipv6,
    }
    path.write_text(json.dumps(snapshot), encoding="utf-8")


# ---------------------------------------------------------------------------
# Test 1: Fresh — etag match
# ---------------------------------------------------------------------------

def test_fresh_etag_match(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    snap = tmp_path / "snap.json"
    _write_snapshot(snap, _LIVE_IPV4, _LIVE_IPV6, _LIVE_ETAG)

    with patch("urllib.request.urlopen", _mock_urlopen(_LIVE_RESPONSE)):
        rc = main(["--snapshot", str(snap)])

    assert rc == 0
    out = capsys.readouterr().out
    assert "CURRENT" in out


# ---------------------------------------------------------------------------
# Test 2: Stale — new IPv4 range present in live but not in snapshot
# ---------------------------------------------------------------------------

def test_stale_new_ipv4(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    snap = tmp_path / "snap.json"
    snap_ipv4 = [r for r in _LIVE_IPV4 if r != "198.41.128.0/17"]  # missing one live range
    _write_snapshot(snap, snap_ipv4, _LIVE_IPV6, "etag-old")

    with patch("urllib.request.urlopen", _mock_urlopen(_LIVE_RESPONSE)):
        rc = main(["--snapshot", str(snap)])

    assert rc == 1
    out = capsys.readouterr().out
    assert "198.41.128.0/17" in out
    assert "NEW" in out


# ---------------------------------------------------------------------------
# Test 3: Stale — range removed from live (present in snapshot, gone from live)
# ---------------------------------------------------------------------------

def test_stale_removed_range(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    snap = tmp_path / "snap.json"
    snap_ipv6 = _LIVE_IPV6 + ["2001:db8::/32"]  # snapshot has extra range
    _write_snapshot(snap, _LIVE_IPV4, snap_ipv6, "etag-old")

    with patch("urllib.request.urlopen", _mock_urlopen(_LIVE_RESPONSE)):
        rc = main(["--snapshot", str(snap)])

    assert rc == 1
    out = capsys.readouterr().out
    assert "2001:db8::/32" in out
    assert "REMOVED" in out


# ---------------------------------------------------------------------------
# Test 4: First run — no snapshot file; all live ranges reported as NEW
# ---------------------------------------------------------------------------

def test_first_run_no_snapshot(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    snap = tmp_path / "nonexistent.json"

    with patch("urllib.request.urlopen", _mock_urlopen(_LIVE_RESPONSE)):
        rc = main(["--snapshot", str(snap)])

    assert rc == 1
    out = capsys.readouterr().out
    for cidr in _LIVE_IPV4:
        assert cidr in out
    for cidr in _LIVE_IPV6:
        assert cidr in out


# ---------------------------------------------------------------------------
# Test 5: --update writes snapshot with live data
# ---------------------------------------------------------------------------

def test_update_writes_snapshot(tmp_path: Path) -> None:
    snap = tmp_path / "snap.json"
    snap_ipv4 = [r for r in _LIVE_IPV4 if r != "198.41.128.0/17"]
    _write_snapshot(snap, snap_ipv4, _LIVE_IPV6, "etag-old")

    with patch("urllib.request.urlopen", _mock_urlopen(_LIVE_RESPONSE)):
        rc = main(["--snapshot", str(snap), "--update"])

    assert rc == 1  # stale this run; update is a side effect
    written = json.loads(snap.read_text(encoding="utf-8"))
    assert set(written["ipv4_cidrs"]) == set(_LIVE_IPV4)
    assert written["etag"] == _LIVE_ETAG
    assert "fetched_at" in written


# ---------------------------------------------------------------------------
# Test 6: --json output is valid JSON with required keys
# ---------------------------------------------------------------------------

def test_json_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    snap = tmp_path / "snap.json"
    snap_ipv4 = [r for r in _LIVE_IPV4 if r != "198.41.128.0/17"]
    _write_snapshot(snap, snap_ipv4, _LIVE_IPV6, "etag-old")

    with patch("urllib.request.urlopen", _mock_urlopen(_LIVE_RESPONSE)):
        rc = main(["--snapshot", str(snap), "--json"])

    assert rc == 1
    out = capsys.readouterr().out.strip()
    data = json.loads(out)
    assert "status" in data
    assert "ipv4" in data
    assert "ipv6" in data
    assert data["status"] == "stale"
    assert "198.41.128.0/17" in data["ipv4"]["new"]


# ---------------------------------------------------------------------------
# Test 7: --quiet suppresses stdout; exit 0 when fresh, exit 1 when stale
# ---------------------------------------------------------------------------

def test_quiet_fresh(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    snap = tmp_path / "snap.json"
    _write_snapshot(snap, _LIVE_IPV4, _LIVE_IPV6, _LIVE_ETAG)

    with patch("urllib.request.urlopen", _mock_urlopen(_LIVE_RESPONSE)):
        rc = main(["--snapshot", str(snap), "--quiet"])

    assert rc == 0
    assert capsys.readouterr().out == ""


def test_quiet_stale(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    snap = tmp_path / "snap.json"
    snap_ipv4 = [r for r in _LIVE_IPV4 if r != "198.41.128.0/17"]
    _write_snapshot(snap, snap_ipv4, _LIVE_IPV6, "etag-old")

    with patch("urllib.request.urlopen", _mock_urlopen(_LIVE_RESPONSE)):
        rc = main(["--snapshot", str(snap), "--quiet"])

    assert rc == 1
    assert capsys.readouterr().out == ""


# ---------------------------------------------------------------------------
# Test 8: Network error → exit 2
# ---------------------------------------------------------------------------

def test_network_error_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    snap = tmp_path / "snap.json"

    with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("connection refused")):
        rc = main(["--snapshot", str(snap)])

    assert rc == 2
    assert "ERROR" in capsys.readouterr().err
