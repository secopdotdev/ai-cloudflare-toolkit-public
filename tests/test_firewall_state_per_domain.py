# ruff: noqa: S101, S106, ANN001, ANN002, ANN003, ANN201, ANN202, E501
# pyright: basic
"""One state file serves several domains: each keeps its own zone ID and cursor."""
from __future__ import annotations

import datetime
import json
import threading
from unittest.mock import patch

import pytest

from cloudflare_toolkit import firewall

_ZONES = {"example.com": "zoneA", "www.example.com": "zoneA",
          "api.example.com": "zoneA", "other.org": "zoneB"}


def _run(fqdn, tmp_path, queries) -> None:
    def graphql(token, query, variables) -> dict[str, object]:
        queries.append((variables["zoneTag"], variables["datetimeGt"]))
        return {"data": {"viewer": {"zones": [{"firewallEventsAdaptive": []}]}}}

    with patch.object(firewall, "api_get", return_value={}), patch.object(
        firewall, "resolve_zone_id", side_effect=lambda token, name: _ZONES[name]
    ), patch.object(firewall, "api_graphql", side_effect=graphql):
        firewall.fetch_events("t", fqdn, tmp_path / "log", tmp_path / "state.json")


def test_second_domain_gets_its_own_zone_and_cursor(tmp_path):
    queries: list[tuple[str, str]] = []
    _run("example.com", tmp_path, queries)
    state = json.loads((tmp_path / "state.json").read_text())
    _run("other.org", tmp_path, queries)
    _run("example.com", tmp_path, queries)
    assert [zone for zone, _ in queries] == ["zoneA", "zoneB", "zoneA"]
    # example.com resumes from where its own first run stopped.
    assert queries[2][1] == state["domains"]["example.com"]["last_seen"]


def test_old_flat_state_is_kept_only_for_the_same_zone(tmp_path):
    seen = (datetime.datetime.now(datetime.UTC) - datetime.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    for fqdn, resumes in (("example.com", True), ("other.org", False)):
        (tmp_path / "state.json").write_text(json.dumps({"zone_id": "zoneA", "last_seen": seen}))
        queries: list[tuple[str, str]] = []
        _run(fqdn, tmp_path, queries)
        assert queries[0][0] == _ZONES[fqdn]
        assert (queries[0][1] == seen) is resumes


def test_old_state_survives_another_domain_running_first(tmp_path):
    seen = (datetime.datetime.now(datetime.UTC) - datetime.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    (tmp_path / "state.json").write_text(json.dumps({"zone_id": "zoneA", "last_seen": seen}))
    queries: list[tuple[str, str]] = []
    _run("other.org", tmp_path, queries)
    _run("example.com", tmp_path, queries)
    assert queries[1] == ("zoneA", seen)
    assert "unclaimed" not in json.loads((tmp_path / "state.json").read_text())


def test_two_names_in_one_zone_share_one_cursor(tmp_path):
    queries: list[tuple[str, str]] = []
    _run("example.com", tmp_path, queries)
    first = json.loads((tmp_path / "state.json").read_text())["domains"]["example.com"]
    _run("www.example.com", tmp_path, queries)
    assert queries[1] == ("zoneA", first["last_seen"])


def test_overlapping_runs_keep_both_cursors(tmp_path):
    def graphql(token, query, variables) -> dict[str, object]:
        if variables["zoneTag"] == "zoneA":
            # other.org runs from start to end while example.com waits for its answer.
            firewall.fetch_events("t", "other.org", tmp_path / "log", tmp_path / "state.json")
        return {"data": {"viewer": {"zones": [{"firewallEventsAdaptive": []}]}}}

    with patch.object(firewall, "api_get", return_value={}), patch.object(
        firewall, "resolve_zone_id", side_effect=lambda token, name: _ZONES[name]
    ), patch.object(firewall, "api_graphql", side_effect=graphql):
        firewall.fetch_events("t", "example.com", tmp_path / "log", tmp_path / "state.json")
    state = json.loads((tmp_path / "state.json").read_text())
    assert sorted(state["domains"]) == ["example.com", "other.org"]


def test_an_old_cursor_no_domain_claims_is_reported(tmp_path, capsys):
    # The zone was deleted and added again, so the old file's zone ID matches nothing.
    (tmp_path / "state.json").write_text(json.dumps({"zone_id": "gone", "last_seen": "2026-01-01T00:00:00Z"}))
    _run("example.com", tmp_path, [])
    assert "old cursor for zone gone" in capsys.readouterr().err
    _run("example.com", tmp_path, [])
    assert "old cursor" not in capsys.readouterr().err


_NO_EVENTS: dict[str, object] = {"data": {"viewer": {"zones": [{"firewallEventsAdaptive": []}]}}}


def test_a_second_writer_waits_until_the_first_has_saved(tmp_path):
    real_write = firewall._write_state
    holding, release = threading.Event(), threading.Event()

    def write(*args, **kwargs):
        if threading.current_thread().name == "first":
            holding.set()  # between its re-read and its replace
            assert release.wait(10)
        real_write(*args, **kwargs)

    def run(fqdn) -> threading.Thread:
        thread = threading.Thread(
            target=firewall.fetch_events,
            args=("t", fqdn, tmp_path / "log", tmp_path / "state.json"),
            name="first" if fqdn == "example.com" else "second",
            daemon=True,
        )
        thread.start()
        return thread

    with patch.object(firewall, "api_get", return_value={}), patch.object(
        firewall, "resolve_zone_id", side_effect=lambda token, name: _ZONES[name]
    ), patch.object(firewall, "api_graphql", return_value=_NO_EVENTS), patch.object(
        firewall, "_write_state", side_effect=write
    ):
        first = run("example.com")
        assert holding.wait(10)
        second = run("other.org")
        second.join(1)
        waited = second.is_alive()
        release.set()
        first.join(10)
        second.join(10)
    state = json.loads((tmp_path / "state.json").read_text())
    assert sorted(state["domains"]) == ["example.com", "other.org"]
    assert waited


def test_a_reset_marker_another_run_saved_is_kept(tmp_path):
    def graphql(token, query, variables) -> dict[str, object]:
        if variables["zoneTag"] == "zoneA":
            # While example.com waits, the file is damaged and other.org's run resets it.
            (tmp_path / "state.json").write_text("{damaged")
            firewall.fetch_events("t", "other.org", tmp_path / "log", tmp_path / "state.json")
        return _NO_EVENTS

    with patch.object(firewall, "api_get", return_value={}), patch.object(
        firewall, "resolve_zone_id", side_effect=lambda token, name: _ZONES[name]
    ), patch.object(firewall, "api_graphql", side_effect=graphql):
        firewall.fetch_events("t", "example.com", tmp_path / "log", tmp_path / "state.json")
    state = json.loads((tmp_path / "state.json").read_text())
    assert state["reset"] is True
    assert sorted(state["domains"]) == ["example.com", "other.org"]


def _ago(**delta) -> str:
    return (datetime.datetime.now(datetime.UTC) - datetime.timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.mark.parametrize("fqdn", ["api.example.com", "www.example.com"], ids=["third-name", "stale-name"])
def test_the_newest_cursor_of_the_zone_and_log_is_used(tmp_path, capsys, fqdn):
    log = str((tmp_path / "log").resolve())
    newest = _ago(minutes=10)
    domains = {
        "www.example.com": {"zone_id": "zoneA", "last_seen": _ago(hours=30), "log": log},
        "example.com": {"zone_id": "zoneA", "last_seen": newest, "log": log, "since": _ago(hours=40)},
    }
    (tmp_path / "state.json").write_text(json.dumps({"domains": domains}))
    queries: list[tuple[str, str]] = []
    _run(fqdn, tmp_path, queries)
    assert queries == [("zoneA", newest)]
    assert "gap" not in capsys.readouterr().err


def test_names_with_their_own_logs_each_get_every_event(tmp_path):
    event = {"rayName": "ray-1", "datetime": _ago(minutes=1)}
    answer = {"data": {"viewer": {"zones": [{"firewallEventsAdaptive": [event]}]}}}
    runs = (("example.com", "apex.log"), ("www.example.com", "www.log"))
    with patch.object(firewall, "api_get", return_value={}), patch.object(
        firewall, "resolve_zone_id", side_effect=lambda token, name: _ZONES[name]
    ), patch.object(firewall, "api_graphql", return_value=answer):
        for fqdn, log in (*runs, *runs):
            firewall.fetch_events("t", fqdn, tmp_path / log, tmp_path / "state.json")
    for _, log in runs:
        assert (tmp_path / log).read_text().count("ray-1") == 1


def test_a_state_directory_that_cannot_be_opened_still_saves_the_cursor(tmp_path):
    folder = tmp_path / "state"
    folder.mkdir()
    folder.chmod(0o300)  # files can be made and replaced, but the directory cannot be opened
    try:
        with patch.object(firewall, "api_get", return_value={}), patch.object(
            firewall, "resolve_zone_id", return_value="zoneA"
        ), patch.object(firewall, "api_graphql", return_value=_NO_EVENTS):
            firewall.fetch_events("t", "example.com", tmp_path / "log", folder / "state.json")
        assert "example.com" in json.loads((folder / "state.json").read_text())["domains"]
    finally:
        folder.chmod(0o700)


_T0 = datetime.datetime(2026, 6, 1, 12, tzinfo=datetime.UTC)


def _hours(n: float) -> datetime.datetime:
    return _T0 + datetime.timedelta(hours=n)


def _event(ray: str, hours: float) -> dict[str, str]:
    return {"rayName": ray, "datetime": _hours(hours).strftime("%Y-%m-%dT%H:%M:%SZ")}


def _at(fqdn, hours, log, tmp_path, *events) -> None:
    """Run *fqdn* at `hours` after T0; the fake returns the events inside the queried window."""

    def graphql(token, query, v) -> dict[str, object]:
        rows = [e for e in events if v["datetimeGt"] < e["datetime"] < v["datetimeLt"]]
        return {"data": {"viewer": {"zones": [{"firewallEventsAdaptive": rows}]}}}

    with patch.object(firewall, "api_get", return_value={}), patch.object(
        firewall, "resolve_zone_id", return_value="zoneA"
    ), patch.object(firewall, "api_graphql", side_effect=graphql), patch.object(
        firewall, "_utcnow", lambda: _hours(hours)
    ):
        firewall.fetch_events("t", fqdn, tmp_path / log, tmp_path / "state.json")


def _count(tmp_path, log: str, ray: str) -> int:
    path = tmp_path / log
    return path.read_text().count(f'"{ray}"') if path.exists() else 0


def test_coverage_does_not_reach_back_over_a_gap(tmp_path, capsys):
    _at("example.com", 0, "events.log", tmp_path)
    _at("www.example.com", 0.5, "events.log", tmp_path)
    _at("example.com", 30, "events.log", tmp_path)  # over 23 h later: part is never fetched
    capsys.readouterr()
    _at("www.example.com", 30.5, "events.log", tmp_path)
    assert "leaving a gap" in capsys.readouterr().err


def test_an_entry_without_a_log_loses_nothing_when_a_second_name_runs_first(tmp_path):
    old ={"zone_id": "zoneA", "last_seen": _event("", 0)["datetime"]}
    (tmp_path / "state.json").write_text(json.dumps({"domains": {"example.com": old}}))
    mid = _event("mid", 1)
    _at("www.example.com", 3, "events.log", tmp_path, mid)
    _at("example.com", 3.1, "events.log", tmp_path, mid)
    assert _count(tmp_path, "events.log", "mid") == 1


def test_a_name_moved_to_the_log_of_a_later_name_loses_nothing(tmp_path):
    mid = _event("mid", 1)
    _at("example.com", 0, "x.log", tmp_path, mid)
    _at("www.example.com", 3, "y.log", tmp_path, mid)
    _at("example.com", 3.1, "y.log", tmp_path, mid)
    assert _count(tmp_path, "y.log", "mid") == 1


def test_a_name_that_changed_logs_does_not_vouch_for_the_new_log(tmp_path):
    mid = _event("mid", 1)
    _at("www.example.com", 0, "y.log", tmp_path, mid)
    _at("example.com", 0, "x.log", tmp_path, mid)
    _at("example.com", 2, "x.log", tmp_path, mid)  # mid goes to x.log only
    _at("example.com", 3, "y.log", tmp_path, mid)
    _at("www.example.com", 3.1, "y.log", tmp_path, mid)
    assert _count(tmp_path, "y.log", "mid") == 1


def test_events_written_to_another_log_are_not_counted_as_written_here(tmp_path):
    late = _event("late", 0.99)  # still inside the overlap, so a later query returns it again
    _at("www.example.com", 0, "y.log", tmp_path, late)
    _at("example.com", 1, "x.log", tmp_path, late)
    _at("example.com", 1.01, "y.log", tmp_path, late)
    _at("www.example.com", 1.02, "y.log", tmp_path, late)
    assert _count(tmp_path, "y.log", "late") == 1


def test_what_any_name_wrote_to_the_log_is_not_written_again(tmp_path):
    log = str((tmp_path / "log").resolve())
    events = [_event("by-apex", -0.01), _event("by-www", -0.01)]
    domains = {
        name: {
            "zone_id": "zoneA",
            "log": log,
            "since": _event("", -1)["datetime"],
            "last_seen": _event("", cursor)["datetime"],
            "seen": {firewall._event_key(e): e["datetime"]},
        }
        for name, cursor, e in (
            ("example.com", -0.08, events[0]),
            ("www.example.com", -0.09, events[1]),
        )
    }
    (tmp_path / "state.json").write_text(json.dumps({"domains": domains}))
    _at("api.example.com", 0, "log", tmp_path, *events)
    assert [_count(tmp_path, "log", e["rayName"]) for e in events] == [0, 0]
