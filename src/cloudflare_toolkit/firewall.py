"""firewall.py — Cloudflare firewall event ingestion via GraphQL API.

Fetches firewall events from firewallEventsAdaptive (1000-event cap per call,
23h lookback hard limit) and appends them as NDJSON to a log file. Cursor state
is persisted across runs. Every query overlaps the previous one, to catch events that
arrive late, and already-written ones are skipped. Delivery is at least once: a run
that stops between appending and saving its cursor writes those events again.

Typical usage, from a scheduled job::

    from pathlib import Path
    from cloudflare_toolkit.cred_store import auto_select_store
    from cloudflare_toolkit.firewall import fetch_events

    store = auto_select_store("cloudflare")
    written = fetch_events(
        token=store.retrieve("CLOUDFLARE_API_TOKEN"),
        fqdn="example.com",
        log_path=Path("/var/log/cloudflare/firewall-events.log"),
        state_path=Path("/var/lib/cloudflare/state.json"),
    )
    print(f"Fetched {written} events")
"""
from __future__ import annotations

import contextlib
import datetime
import json
import os
import stat
import sys
import tempfile
from collections.abc import Callable, Generator
from pathlib import Path
from typing import Any, cast

from cloudflare_toolkit._http import api_get, api_graphql, resolve_zone_id

_GRAPHQL_QUERY = """\
query ($zoneTag: String!, $datetimeGt: String!, $datetimeLt: String!) {
  viewer {
    zones(filter: {zoneTag: $zoneTag}) {
      firewallEventsAdaptive(
        filter: {datetime_gt: $datetimeGt, datetime_lt: $datetimeLt}
        limit: 1000
        orderBy: [datetime_ASC]
      ) {
        action
        clientCountryName
        clientIP
        clientRequestHTTPHost
        clientRequestHTTPMethodName
        clientRequestPath
        datetime
        rayName
        ruleId
        source
        userAgent
      }
    }
  }
}
"""

_MAX_LOOKBACK_HOURS = 23  # firewallEventsAdaptive's hard cap
_FALLBACK_MINUTES = 15    # first-run window when no cursor exists
_OVERLAP = datetime.timedelta(minutes=5)  # events can reach analytics late: re-read this much
_PAGE_LIMIT = 1000        # the query's `limit`
_TS = "%Y-%m-%dT%H:%M:%SZ"


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


def events_from_response(result: dict[str, Any], fqdn: str, zone_id: str) -> list[dict[str, Any]]:
    """The events in a `_GRAPHQL_QUERY` response. Raises `RuntimeError` on any unusable answer."""
    if result.get("errors"):
        raise RuntimeError(f"CF GraphQL errors: {result['errors']}")

    data: dict[str, Any] | None = result.get("data")
    if data is None:
        raise RuntimeError("CF GraphQL returned null data")

    zones: list[dict[str, Any]] = data.get("viewer", {}).get("zones") or []
    if not zones:
        raise RuntimeError(
            f"CF GraphQL returned no zone for {fqdn!r} (zone ID {zone_id}) — check that the "
            "token covers this zone and has Analytics Read"
        )
    events: list[dict[str, Any]] = zones[0].get("firewallEventsAdaptive") or []
    if len(events) >= _PAGE_LIMIT:
        print(
            f"WARNING: the firewall query hit its {_PAGE_LIMIT}-row limit; later events in "
            "this window are not in this result",
            file=sys.stderr,
        )
    return events


def _event_key(event: dict[str, Any]) -> str:
    """Identity of one event. One request (`rayName`) can fire several rules."""
    return "|".join(
        str(event.get(k) or "") for k in ("rayName", "datetime", "source", "ruleId", "action")
    )


def _next_cursor(events: list[dict[str, Any]], last_seen: str, utcnow: datetime.datetime) -> str:
    """Where the next run's (exclusive) `datetime_gt` starts."""
    trailing = (utcnow - _OVERLAP).strftime(_TS)
    if len(events) < _PAGE_LIMIT:
        return max(trailing, last_seen)
    # A full page may stop part way through its newest second, so read that second again.
    newest = str(events[-1]["datetime"])
    again = (datetime.datetime.fromisoformat(newest) - datetime.timedelta(seconds=1)).strftime(_TS)
    if last_seen < trailing < again:
        return trailing
    if again > last_seen:
        return again
    print(
        f"WARNING: over {_PAGE_LIMIT} events at {newest}; the rest of that second is not fetched",
        file=sys.stderr,
    )
    return newest


def _write_state(
    state_path: Path,
    state: dict[str, Any],
    mode: int | None = None,
    before_replace: Callable[[], object] | None = None,
) -> None:
    """Replace the state file in one step, so a crash leaves the old or the new one.

    The file gets *mode*, else keeps the existing file's mode (a new file gets 0600).
    *before_replace* runs once the new content is on disk; if writing it fails, it never runs.
    """
    state_path.parent.mkdir(parents=True, exist_ok=True)
    if mode is None and state_path.exists():
        mode = stat.S_IMODE(state_path.stat().st_mode)
    fd, tmp = tempfile.mkstemp(dir=state_path.parent, prefix=f"{state_path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        if before_replace is not None:
            before_replace()
        os.replace(tmp, state_path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def _lock_directory(folder: Path) -> int | None:
    """An open descriptor holding the lock on *folder*, or None where it cannot be locked."""
    if sys.platform == "win32":
        return None
    import fcntl

    try:
        fd = os.open(folder, os.O_RDONLY)
    except OSError:  # no read permission
        return None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
    except OSError:  # NFS has no exclusive lock on a directory
        os.close(fd)
        return None
    return fd


@contextlib.contextmanager
def _state_lock(state_path: Path) -> Generator[None]:
    """Make runs that share the state file take turns. The OS drops the lock if one dies.

    The state directory itself is locked, so no lock file is left behind. Where that cannot
    be done (Windows, an unreadable directory, NFS), `<state file>.lock` is locked instead.
    """
    state_path.parent.mkdir(parents=True, exist_ok=True)
    fd = _lock_directory(state_path.parent)
    if fd is not None:
        try:
            yield
        finally:
            os.close(fd)
        return
    with state_path.with_name(f"{state_path.name}.lock").open("a+b") as fh:
        if sys.platform == "win32":
            import msvcrt

            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            yield  # closing the file releases it


def _unclaimed_of(state: dict[str, Any]) -> dict[str, Any]:
    """The cursor of a flat state file (`zone_id`, `last_seen`), which names no domain.

    It is kept aside until the domain whose zone it holds claims it, so another domain
    running first cannot discard that cursor.
    """
    if state.get("unclaimed"):
        return state["unclaimed"]
    if state.get("zone_id"):
        return {"zone_id": state["zone_id"], "last_seen": state.get("last_seen")}
    return {}


def _check_state(state: Any) -> None:  # noqa: ANN401 -- whatever JSON the file held
    """Raise `ValueError` or `TypeError` unless *state* has a shape `fetch_events` can use."""
    if not isinstance(state, dict):
        raise TypeError("not a JSON object")
    top = cast(dict[str, Any], state)
    domains: Any = top.get("domains") or {}
    unclaimed: Any = top.get("unclaimed") or {}
    if not isinstance(domains, dict) or not isinstance(unclaimed, dict):
        raise TypeError("`domains` or `unclaimed` is not an object")
    if unclaimed and "zone_id" not in unclaimed:
        raise ValueError("`unclaimed` names no zone")
    for entry in [top, cast(Any, unclaimed), *cast(dict[str, Any], domains).values()]:
        if not isinstance(entry, dict):
            raise TypeError("a domain entry is not an object")
        fields = cast(dict[str, Any], entry)
        if not isinstance(fields.get("seen", {}), dict):
            raise TypeError("`seen` is not an object")
        for name in ("last_seen", "since"):
            when: Any = fields.get(name)
            if when and datetime.datetime.fromisoformat(when).tzinfo is None:
                raise ValueError(f"`{name}` has no time zone")


def _read_state(state_path: Path) -> dict[str, Any]:
    """The saved state, or `{}` if there is none.

    A file that does not parse or has the wrong shape is renamed aside, never overwritten,
    and replaced by a `reset` marker so that this run and later ones look back the full
    window. An `OSError` is raised: the file may well be valid.
    """
    try:
        raw = state_path.read_bytes()
    except FileNotFoundError:
        return {}
    try:
        state: Any = json.loads(raw.decode("utf-8"))
        _check_state(state)
    except (ValueError, TypeError) as exc:
        mode = stat.S_IMODE(state_path.stat().st_mode)
        stamp = _utcnow().strftime("%Y%m%dT%H%M%SZ")
        aside = state_path.with_name(f"{state_path.name}.corrupted-{stamp}")
        n = 1
        while aside.exists():
            aside = state_path.with_name(f"{state_path.name}.corrupted-{stamp}-{n}")
            n += 1
        _write_state(state_path, {"reset": True}, mode, lambda: state_path.replace(aside))
        print(
            f"WARNING: {state_path} is unreadable ({exc}); kept as {aside}. Starting from the "
            f"last {_MAX_LOOKBACK_HOURS} h; earlier events may be missing.",
            file=sys.stderr,
        )
        return {"reset": True}
    return cast(dict[str, Any], state)


def fetch_events(
    token: str,
    fqdn: str,
    log_path: Path,
    state_path: Path,
) -> int:
    """Fetch new firewall events and append them to *log_path*.

    Returns the number of events written. Raises on unrecoverable API errors.
    The caller is responsible for env var loading and error reporting.
    """
    state = _read_state(state_path)

    # State is kept per domain: one domain's zone ID and cursor must not serve another.
    domains: dict[str, Any] = state.get("domains") or {}
    key = fqdn.rstrip(".").lower()
    own: dict[str, Any] = domains.get(key) or {}

    # Zone ID — cached in state; re-resolved on any lookup error.
    zone_id: str = own.get("zone_id", "")
    if zone_id:
        try:
            failed = api_get(token, f"/zones/{zone_id}").get("success") is False
        except (OSError, ValueError):  # OSError covers HTTPError, URLError and timeouts
            failed = True
        if failed:
            print(f"Cached zone ID {zone_id!r} failed its lookup — re-resolving", file=sys.stderr)
            zone_id = ""
    if not zone_id:
        zone_id = resolve_zone_id(token, fqdn)

    # Names of one zone that write to one log share what that log already has, or its events
    # would be written once per name. A name with a log of its own keeps its own cursor.
    log = str(log_path.resolve())
    peers = [
        e for name, e in domains.items()
        if name != key and e.get("zone_id") == zone_id and e.get("log") == log
    ]
    unclaimed = _unclaimed_of(state)
    claimed = ""  # the zone ID of the unclaimed cursor, if this run takes it
    if not own and not peers and unclaimed:
        if unclaimed["zone_id"] == zone_id:
            own, claimed = unclaimed, zone_id
        else:
            print(
                f"NOTE: {state_path} holds an old cursor for zone {unclaimed['zone_id']}, which "
                f"is not {fqdn}'s zone. If that zone was re-created, its earlier events may "
                "be missing.",
                file=sys.stderr,
            )

    # Cursor with 23h lookback cap.
    utcnow = _utcnow()
    now_str = utcnow.strftime(_TS)
    max_back = (utcnow - datetime.timedelta(hours=_MAX_LOOKBACK_HOURS)).strftime(_TS)
    fallback = (utcnow - datetime.timedelta(minutes=_FALLBACK_MINUTES)).strftime(_TS)
    # After a state reset, a domain with no cursor has lost one: look back the full window.
    reset = bool(state.get("reset"))
    # Another name's cursor is taken only if that name has been writing this log since before
    # this one's mark; otherwise what lies between would reach no log.
    mark = own.get("last_seen") or (max_back if reset else fallback)
    entry = max(
        [own, *(e for e in peers if (e.get("since") or "~") <= mark)],
        key=lambda e: e.get("last_seen") or "",
    )
    lost_cursor = reset and not entry.get("last_seen")
    raw_last: str = entry.get("last_seen") or (max_back if lost_cursor else fallback)
    last_seen = raw_last if raw_last >= max_back else max_back
    gap_seconds = 0
    if raw_last != last_seen:
        fromiso = datetime.datetime.fromisoformat
        gap_seconds = int((fromiso(last_seen) - fromiso(raw_last)).total_seconds())
        print(
            f"WARNING: last_seen {raw_last!r} is over {_MAX_LOOKBACK_HOURS}h old — clamped to "
            f"{last_seen}, leaving a gap of {gap_seconds} s that is not fetched",
            file=sys.stderr,
        )

    result = api_graphql(
        token,
        _GRAPHQL_QUERY,
        {"zoneTag": zone_id, "datetimeGt": last_seen, "datetimeLt": now_str},
    )

    events = events_from_response(result, fqdn, zone_id)
    # The query overlaps earlier runs; `seen` holds what they already wrote.
    seen: dict[str, str] = {}
    for e in [own, *peers]:
        if e.get("log") in (None, log):  # what went to another log is not in this one
            seen.update(e.get("seen") or {})
    new = [e for e in events if _event_key(e) not in seen]
    seen.update({_event_key(e): str(e.get("datetime") or "") for e in events})

    # Append NDJSON + heartbeat.
    log_path.parent.mkdir(parents=True, exist_ok=True)
    # The log holds visitor IP addresses: a new one is private; an existing one keeps its mode.
    fd = os.open(log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        for event in new:
            f.write(json.dumps(event) + "\n")
        heartbeat: dict[str, Any] = {
            "action": "heartbeat",
            "datetime": now_str,
            "type": "heartbeat",
            "events_fetched": len(new),
        }
        if gap_seconds:
            heartbeat["gap_seconds"] = gap_seconds
        if lost_cursor:
            # How much is missing is unknown: anything before this time may be.
            heartbeat["state_reset"] = True
            heartbeat["gap_before"] = last_seen
        if len(events) >= _PAGE_LIMIT:
            heartbeat["truncated"] = True
        f.write(json.dumps(heartbeat) + "\n")

    # Advance cursor.
    cursor = _next_cursor(events, last_seen, utcnow)
    # Where this log's unbroken run of events for the zone starts: an earlier start counts only
    # if its writer wrote this log and had got at least as far as this query starts.
    since = min(
        [last_seen]
        + [
            e["since"] for e in [own, *peers]
            if e.get("since") and e.get("log") == log and e.get("zone_id") == zone_id
            and (e.get("last_seen") or "") >= last_seen
        ]
    )
    mine = {
        "zone_id": zone_id,
        "log": log,
        "since": since,
        "last_seen": cursor,
        "seen": {k: when for k, when in seen.items() if when > cursor},
    }
    # Read again: another domain may have saved its cursor while this run was fetching.
    with _state_lock(state_path):
        current = _read_state(state_path)
        domains = {**(current.get("domains") or {}), key: mine}
        unclaimed = _unclaimed_of(current)
        if unclaimed.get("zone_id") == claimed:
            unclaimed = {}
        # `reset` stays: the file does not say which other domains had a cursor.
        _write_state(
            state_path,
            {
                "domains": domains,
                **({"unclaimed": unclaimed} if unclaimed else {}),
                **({"reset": True} if reset or current.get("reset") else {}),
            },
        )

    return len(new)
