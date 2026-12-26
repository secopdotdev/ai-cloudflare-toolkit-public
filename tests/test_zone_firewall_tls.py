# ruff: noqa: ANN001, ANN201, ANN202
# pyright: basic
"""Zone lookup, firewall state, `tls disable` and the Caddy snippet."""
from __future__ import annotations

import datetime
import json
import stat
from pathlib import Path
from unittest.mock import patch

import pytest

from cloudflare_toolkit import _http, firewall
from cloudflare_toolkit.cli import main

_ROOT = Path(__file__).resolve().parents[1]
_NOW = datetime.datetime(2026, 12, 20, 12, 0, 0, tzinfo=datetime.UTC)
_MAX_BACK = "2026-12-19T13:00:00Z"  # _NOW - 23 h
_EMPTY = {"data": {"viewer": {"zones": [{"firewallEventsAdaptive": []}]}}}


def test_zone_lookup_asks_only_for_active_zones():
    def get(token, path):
        # A pending child zone exists beside the active parent.
        if path == "/zones?name=app.example.com":
            return {"success": True, "result": [{"id": "pending-child"}]}
        active = path == "/zones?name=example.com&status=active"
        return {"success": True, "result": [{"id": "parent"}] if active else []}

    with patch.object(_http, "api_get", get):
        assert _http.resolve_zone_id("t", "app.example.com") == "parent"


def test_zone_lookup_failure_does_not_walk_to_the_parent():
    answer = {"success": False, "errors": [{"message": "nope"}], "result": None}
    with patch.object(_http, "api_get", return_value=answer) as get:
        with pytest.raises(RuntimeError, match="nope"):
            _http.resolve_zone_id("t", "app.example.com")
    assert get.call_count == 1


def _ingest(tmp_path: Path, graphql=None) -> list[dict]:
    """Run one ingest; return the query variables sent."""
    queries: list[dict] = []

    def query(token, q, variables):
        queries.append(variables)
        if graphql:
            raise graphql
        return _EMPTY

    with patch.object(firewall, "_utcnow", lambda: _NOW), patch.object(
        firewall, "api_get", return_value={}
    ), patch.object(firewall, "resolve_zone_id", return_value="z"), patch.object(
        firewall, "api_graphql", side_effect=query
    ):
        firewall.fetch_events("t", "example.com", tmp_path / "log", tmp_path / "state.json")
    return queries


def _heartbeat(tmp_path: Path) -> dict:
    return json.loads((tmp_path / "log").read_text().splitlines()[-1])


def test_unreadable_by_os_is_raised_and_left_in_place(tmp_path):
    state = tmp_path / "state.json"
    state.write_text("{}")
    with patch.object(Path, "read_bytes", side_effect=PermissionError("denied")), patch.object(
        Path, "read_text", side_effect=PermissionError("denied")
    ), pytest.raises(PermissionError):
        _ingest(tmp_path)
    assert list(tmp_path.iterdir()) == [state]


@pytest.mark.parametrize("content", ["{}", "not json"], ids=["valid", "corrupt"])
def test_state_write_keeps_the_file_mode(content, tmp_path):
    state = tmp_path / "state.json"
    state.write_text(content)
    state.chmod(0o640)
    _ingest(tmp_path)
    assert stat.S_IMODE(state.stat().st_mode) == 0o640


def test_corrupt_state_restarts_23h_back_and_records_the_gap(tmp_path):
    (tmp_path / "state.json").write_text("not json")
    assert _ingest(tmp_path)[0]["datetimeGt"] == _MAX_BACK
    beat = _heartbeat(tmp_path)
    assert beat["state_reset"] is True
    assert beat["gap_before"] == _MAX_BACK
    _ingest(tmp_path)
    assert not {"state_reset", "gap_before"} & set(_heartbeat(tmp_path))


def test_reset_survives_a_run_that_fails_after_the_set_aside(tmp_path):
    (tmp_path / "state.json").write_text("not json")
    with pytest.raises(OSError, match="down"):
        _ingest(tmp_path, graphql=OSError("down"))
    assert _ingest(tmp_path)[0]["datetimeGt"] == _MAX_BACK
    assert _heartbeat(tmp_path)["state_reset"] is True


@pytest.mark.parametrize(("still_enabled", "code"), [(True, 1), (False, 0)])
def test_tls_disable_exit_code_follows_the_response(still_enabled, code, capsys):
    with patch("cloudflare_toolkit.cli.tls.resolve_zone", return_value=("z", "example.com")), patch(
        "cloudflare_toolkit.cli.tls.set_aop_enabled", return_value=still_enabled
    ):
        rc = main(["tls", "disable", "--fqdn", "example.com", "--token", "fake-token", "--yes"])
    assert rc == code
    out = capsys.readouterr()
    assert json.loads(out.out)["aop_enabled"] is still_enabled
    assert ("still enabled" in out.err) is still_enabled


def test_caddy_snippet_states_where_import_goes():
    text = (_ROOT / "templates/caddy/snippets/cloudflare-allowlist.caddy").read_text()
    comments = " ".join(ln.lstrip("# ") for ln in text.splitlines() if ln.startswith("#"))
    assert "before any `handle` block" in comments
