# ruff: noqa: ANN001, ANN003, ANN201, ANN202, ANN204, E501
# pyright: basic
"""Firewall ingest: cursor, state file and GraphQL edge cases, against an in-memory fake."""
from __future__ import annotations

import datetime
import json
import urllib.error
from contextlib import contextmanager
from email.message import Message
from pathlib import Path
from unittest.mock import patch

import pytest

from cloudflare_toolkit import firewall
from cloudflare_toolkit.cli import firewall as cli_firewall
from cloudflare_toolkit.cli import main

_TS = "%Y-%m-%dT%H:%M:%SZ"
_NOW = datetime.datetime(2026, 12, 20, 12, 0, 0, tzinfo=datetime.UTC)


def stamp(**ago) -> str:
    return (_NOW - datetime.timedelta(**ago)).strftime(_TS)


def event(ray: str, when: str, **extra) -> dict[str, str]:
    return {"rayName": ray, "datetime": when, "action": "block", "source": "waf", "ruleId": "r1", **extra}


class FakeCf:
    """The GraphQL dataset holds `events`; each query returns at most 1000, oldest first."""

    def __init__(self) -> None:
        self.events: list[dict[str, str]] = []
        self.queries: list[dict[str, str]] = []
        self.zone_lists: list | None = None  # overrides `data.viewer.zones`

    def graphql(self, token, query, variables):
        self.queries.append(variables)
        hits = sorted(
            (e for e in self.events if variables["datetimeGt"] < e["datetime"] < variables["datetimeLt"]),
            key=lambda e: e["datetime"],
        )[:1000]
        zones = [{"firewallEventsAdaptive": hits}] if self.zone_lists is None else self.zone_lists
        return {"data": {"viewer": {"zones": zones}}}


@contextmanager
def fake_cf(cf: FakeCf, now: datetime.datetime = _NOW):
    with patch.object(firewall, "_utcnow", lambda: now), patch.object(
        firewall, "api_get", return_value={}
    ), patch.object(firewall, "resolve_zone_id", return_value="zoneA"), patch.object(
        firewall, "api_graphql", side_effect=cf.graphql
    ):
        yield


def ingest(cf: FakeCf, tmp_path: Path, now: datetime.datetime = _NOW) -> int:
    with fake_cf(cf, now):
        return firewall.fetch_events("t", "example.com", tmp_path / "log", tmp_path / "state.json")


def rays(tmp_path: Path) -> list[str]:
    lines = (tmp_path / "log").read_text().splitlines()
    return [e["rayName"] for e in map(json.loads, lines) if e.get("type") != "heartbeat"]


def heartbeat(tmp_path: Path) -> dict:
    return json.loads((tmp_path / "log").read_text().splitlines()[-1])


def entry(tmp_path: Path) -> dict:
    return json.loads((tmp_path / "state.json").read_text())["domains"]["example.com"]


# ── empty zone list ──────────────────────────────────────────────────────────


def test_ingest_empty_zone_list_is_a_clear_error_and_moves_nothing(tmp_path):
    cf = FakeCf()
    cf.zone_lists = []
    with pytest.raises(RuntimeError, match="example.com.*Analytics Read"):
        ingest(cf, tmp_path)
    assert not (tmp_path / "state.json").exists()
    assert not (tmp_path / "log").exists()


def test_digest_empty_zone_list_is_a_clear_error(capsys):
    cf = FakeCf()
    cf.zone_lists = []
    with patch.object(cli_firewall, "resolve_zone_id", return_value="zoneA"), patch.object(
        cli_firewall, "api_graphql", side_effect=cf.graphql
    ):
        rc = main(["firewall", "digest", "--fqdn", "example.com", "--token", "fake-token"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "example.com" in err
    assert "Analytics Read" in err


# ── cursor loses nothing ─────────────────────────────────────────────────────


def test_event_arriving_late_is_fetched_once(tmp_path):
    cf = FakeCf()
    cf.events = [event("seen", stamp(minutes=1))]
    assert ingest(cf, tmp_path) == 1
    cf.events.append(event("late", stamp(minutes=2)))  # older than "seen", visible only now
    assert ingest(cf, tmp_path, _NOW + datetime.timedelta(minutes=1)) == 1
    assert ingest(cf, tmp_path, _NOW + datetime.timedelta(minutes=2)) == 0
    assert rays(tmp_path) == ["seen", "late"]


def test_event_arriving_after_an_empty_run_is_fetched(tmp_path):
    cf = FakeCf()
    assert ingest(cf, tmp_path) == 0
    cf.events = [event("late", stamp(minutes=2))]
    assert ingest(cf, tmp_path, _NOW + datetime.timedelta(minutes=1)) == 1


def test_two_events_of_one_request_are_both_kept(tmp_path):
    cf = FakeCf()
    cf.events = [event("ray", stamp(minutes=1), ruleId="a", action="log")]
    ingest(cf, tmp_path)
    cf.events.append(event("ray", stamp(minutes=1), ruleId="b"))
    assert ingest(cf, tmp_path, _NOW + datetime.timedelta(minutes=1)) == 1


def test_full_page_ending_mid_second_loses_no_event(tmp_path):
    cf = FakeCf()
    cf.events = [event(f"a{i}", stamp(hours=2)) for i in range(999)]
    cf.events += [event(f"b{i}", stamp(hours=1)) for i in range(5)]
    (tmp_path / "state.json").write_text(
        json.dumps({"domains": {"example.com": {"zone_id": "zoneA", "last_seen": stamp(hours=3)}}})
    )
    assert ingest(cf, tmp_path) == 1000
    assert ingest(cf, tmp_path) == 4
    assert sorted(rays(tmp_path)) == sorted(e["rayName"] for e in cf.events)


def test_state_write_failure_keeps_the_old_state(tmp_path):
    cf = FakeCf()
    ingest(cf, tmp_path)
    before = (tmp_path / "state.json").read_text()
    with patch("os.replace", side_effect=OSError("disk full")), pytest.raises(OSError, match="disk full"):
        ingest(cf, tmp_path, _NOW + datetime.timedelta(minutes=1))
    assert (tmp_path / "state.json").read_text() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["log", "state.json"]


# ── cursor advance and empty results ─────────────────────────────────────────


def test_empty_result_writes_a_heartbeat_and_advances_the_cursor(tmp_path):
    cf = FakeCf()
    assert ingest(cf, tmp_path) == 0
    assert heartbeat(tmp_path) == {
        "action": "heartbeat", "type": "heartbeat", "datetime": stamp(), "events_fetched": 0,
    }  # fmt: skip
    assert entry(tmp_path)["last_seen"] == stamp(minutes=5)
    later = _NOW + datetime.timedelta(hours=1)
    ingest(cf, tmp_path, later)
    assert cf.queries[-1]["datetimeGt"] == stamp(minutes=5)
    assert entry(tmp_path)["last_seen"] == (later - datetime.timedelta(minutes=5)).strftime(_TS)


def test_state_remembers_only_events_the_next_query_can_return(tmp_path):
    cf = FakeCf()
    cf.events = [event("old", stamp(minutes=10)), event("recent", stamp(minutes=1))]
    ingest(cf, tmp_path)
    assert [key.split("|")[0] for key in entry(tmp_path)["seen"]] == ["recent"]


# ── gap and row cap surfaced ─────────────────────────────────────────────────


def write_state(tmp_path: Path, **fields) -> None:
    state = {"domains": {"example.com": {"zone_id": "zoneA", **fields}}}
    (tmp_path / "state.json").write_text(json.dumps(state))


def test_clamped_cursor_reports_the_gap(tmp_path, capsys):
    write_state(tmp_path, last_seen=stamp(hours=25))
    ingest(FakeCf(), tmp_path)
    assert heartbeat(tmp_path)["gap_seconds"] == 2 * 3600
    assert "gap of 7200 s" in capsys.readouterr().err


def test_full_page_is_reported(tmp_path, capsys):
    cf = FakeCf()
    cf.events = [event(f"r{i}", stamp(minutes=1)) for i in range(1000)]
    ingest(cf, tmp_path)
    assert heartbeat(tmp_path)["truncated"] is True
    assert "1000-row limit" in capsys.readouterr().err


def test_ordinary_run_reports_neither(tmp_path, capsys):
    cf = FakeCf()
    cf.events = [event("r", stamp(minutes=1))]
    ingest(cf, tmp_path)
    assert not {"gap_seconds", "truncated"} & set(heartbeat(tmp_path))
    assert capsys.readouterr().err == ""


# ── corrupt state preserved ──────────────────────────────────────────────────


@pytest.mark.parametrize(
    "content",
    [
        b'{"domains": ',
        b"\xff\xfe\x00",
        b"[]",
        b'{"domains": 3}',
        b'{"domains": {"example.com": "x"}}',
        b'{"domains": {"example.com": {"last_seen": "nonsense"}}}',
        b'{"domains": {"example.com": {"seen": []}}}',
    ],
)
def test_unreadable_state_is_kept_aside_and_reported(content, tmp_path, capsys):
    (tmp_path / "state.json").write_bytes(content)
    ingest(FakeCf(), tmp_path)
    kept = list(tmp_path.glob("state.json.corrupted-*"))
    assert [p.read_bytes() for p in kept] == [content]
    assert kept[0].name in capsys.readouterr().err
    assert entry(tmp_path)["zone_id"] == "zoneA"


def test_corrupt_state_stays_when_the_reset_marker_cannot_be_written(tmp_path, capsys):
    state = tmp_path / "state.json"
    state.write_bytes(b"broken")
    with patch.object(firewall.os, "fsync", side_effect=OSError("disk full")), \
         pytest.raises(OSError, match="disk full"):
        ingest(FakeCf(), tmp_path)
    assert state.read_bytes() == b"broken"  # so the next run still sees it and looks back fully
    assert list(tmp_path.iterdir()) == [state]
    cf = FakeCf()
    ingest(cf, tmp_path)
    assert cf.queries[0]["datetimeGt"] == stamp(hours=23)


def test_a_second_corrupt_state_does_not_overwrite_the_first(tmp_path):
    for content in (b"first", b"second"):
        (tmp_path / "state.json").write_bytes(content)
        ingest(FakeCf(), tmp_path)
    assert sorted(p.read_bytes() for p in tmp_path.glob("state.json.corrupted-*")) == [b"first", b"second"]


# ── cached zone ID ───────────────────────────────────────────────────────────


def _ingest_with_cached_zone(tmp_path: Path, lookup) -> str:
    """Ingest with `old` cached for the domain; return the zone ID the query used."""
    write_state(tmp_path, last_seen=stamp(hours=1))
    state = tmp_path / "state.json"
    state.write_text(state.read_text().replace("zoneA", "old"))
    cf = FakeCf()
    with fake_cf(cf), patch.object(firewall, "api_get", side_effect=lookup):
        firewall.fetch_events("t", "example.com", tmp_path / "log", state)
    assert entry(tmp_path)["zone_id"] == cf.queries[0]["zoneTag"]
    return cf.queries[0]["zoneTag"]


@pytest.mark.parametrize(
    "failure",
    [
        *[urllib.error.HTTPError("u", code, "no", Message(), None) for code in (400, 403, 404, 500)],
        urllib.error.URLError("unreachable"),
        TimeoutError(),
        ValueError("not JSON"),
        {"success": False, "errors": [{"message": "Invalid zone identifier"}]},
    ],
    ids=str,
)
def test_cached_zone_id_is_resolved_again_on_any_lookup_error(failure, tmp_path):
    def lookup(token, path):
        if isinstance(failure, Exception):
            raise failure
        return failure

    assert _ingest_with_cached_zone(tmp_path, lookup) == "zoneA"


def test_cached_zone_id_that_still_answers_is_kept(tmp_path):
    assert _ingest_with_cached_zone(tmp_path, lambda token, path: {"success": True}) == "old"


def test_digest_reports_a_full_page(capsys):
    cf = FakeCf()
    now = datetime.datetime.now(datetime.UTC)
    when = (now - datetime.timedelta(hours=1)).strftime(_TS)
    cf.events = [event(f"r{i}", when) for i in range(1000)]
    argv = ["--fqdn", "example.com", "--token", "fake-token"]
    with patch.object(cli_firewall, "resolve_zone_id", return_value="zoneA"), patch.object(
        cli_firewall, "api_graphql", side_effect=cf.graphql
    ):
        rc = main(["firewall", "digest", *argv])
    assert rc == 0
    assert "1000-row limit" in capsys.readouterr().err
