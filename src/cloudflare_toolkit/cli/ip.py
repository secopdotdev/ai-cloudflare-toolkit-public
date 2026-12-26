"""cli/ip.py — `cft ip` noun: `freshness` verb.

`/client/v4/ips` takes no authentication, so this verb does not call
`_shared.add_common_credential_args`.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import cast

from cloudflare_toolkit.cli import _shared

_CF_IPS_URL = "https://api.cloudflare.com/client/v4/ips"
_DEFAULT_SNAPSHOT = Path.home() / ".cloudflare" / "ip-snapshot.json"


def _now_utc() -> str:
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _str_list(val: object) -> list[str]:
    if not isinstance(val, list):
        return []
    return [str(item) for item in cast("list[object]", val)]


def _str_val(val: object, default: str = "") -> str:
    return str(val) if isinstance(val, str) else default


def _fetch_live() -> dict[str, object]:
    req = urllib.request.Request(_CF_IPS_URL, headers={"Accept": "application/json"})  # noqa: S310
    with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310
        raw: object = json.loads(resp.read())
    if not isinstance(raw, dict):
        raise ValueError(f"Unexpected response shape: {type(raw)}")
    return raw  # type: ignore[return-value]


def _load_snapshot(path: Path) -> dict[str, object] | None:
    if not path.exists():
        return None
    try:
        raw: object = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("snapshot root is not a JSON object")
        return raw  # type: ignore[return-value]
    except (json.JSONDecodeError, OSError, ValueError) as exc:
        print(
            f"WARNING: snapshot corrupt or unreadable ({exc}); treating as first run.",
            file=sys.stderr,
        )
        return None


def _write_snapshot(path: Path, data: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _diff(live: list[str], snap: list[str]) -> tuple[list[str], list[str], int]:
    live_set = set(live)
    snap_set = set(snap)
    new = sorted(live_set - snap_set)
    removed = sorted(snap_set - live_set)
    unchanged = len(live_set & snap_set)
    return new, removed, unchanged


def register(subparsers: _shared.SubParsersAction) -> None:
    """Register the `ip` noun and its verbs on the top-level subparsers."""
    parser = subparsers.add_parser(
        "ip",
        name_line="cft ip - Cloudflare published IP range operations",
        what_when=(
            "Checks whether a local Cloudflare published IP-range snapshot "
            "is current. Reach for this noun before trusting an allowlist "
            "built from Cloudflare's edge IP ranges."
        ),
        examples=["cft ip freshness"],
    )
    verb_subparsers = parser.add_subparsers(dest="verb", required=True)
    _register_freshness(verb_subparsers)


def _register_freshness(verb_subparsers: _shared.SubParsersAction) -> None:
    parser = verb_subparsers.add_parser(
        "freshness",
        name_line="cft ip freshness - is the local Cloudflare IP-range snapshot current?",
        what_when=(
            "Fetches Cloudflare's published IP ranges (no authentication "
            "required) and compares them against a local snapshot, "
            "reporting NEW/REMOVED/UNCHANGED ranges."
        ),
        examples=["cft ip freshness", "cft ip freshness --update", "cft ip freshness --quiet"],
    )
    parser.add_argument(
        "--snapshot",
        type=Path,
        default=_DEFAULT_SNAPSHOT,
        metavar="PATH",
        help=f"Path to local snapshot JSON file (default: {_DEFAULT_SNAPSHOT}).",
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help="Overwrite snapshot with live data after reporting (default: off).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON output (default: off).",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress output; exit 0 if fresh, 1 if stale (default: off).",
    )
    parser.set_defaults(func=_cmd_freshness)


def _cmd_freshness(args: argparse.Namespace) -> int:  # noqa: C901
    """Fetch live Cloudflare IP ranges, diff against the local snapshot, and report."""
    snapshot_path: Path = args.snapshot

    try:
        live_data = _fetch_live()
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print(f"ERROR: network failure fetching {_CF_IPS_URL}: {exc}", file=sys.stderr)
        return _shared.EXIT_USAGE_ERROR

    if not live_data.get("success"):
        print(f"ERROR: Cloudflare API returned non-success: {live_data}", file=sys.stderr)
        return _shared.EXIT_USAGE_ERROR

    result_raw = live_data.get("result")
    empty: dict[str, object] = {}
    result: dict[str, object] = result_raw if isinstance(result_raw, dict) else empty  # type: ignore[assignment]

    live_ipv4 = _str_list(result.get("ipv4_cidrs"))
    live_ipv6 = _str_list(result.get("ipv6_cidrs"))
    live_etag = _str_val(result.get("etag"))
    fetched_at = _now_utc()

    if not (live_ipv4 and live_ipv6):
        print(
            f"ERROR: {_CF_IPS_URL} returned no IPv4 or no IPv6 ranges; nothing compared or saved",
            file=sys.stderr,
        )
        return _shared.EXIT_USAGE_ERROR

    snap = _load_snapshot(snapshot_path)
    first_run = snap is None

    # The ranges themselves are compared: an equal etag says nothing about what was saved.
    snap_ipv4 = _str_list(snap.get("ipv4_cidrs") if snap else None)
    snap_ipv6 = _str_list(snap.get("ipv6_cidrs") if snap else None)
    snap_etag_val = _str_val(snap.get("etag") if snap else None)
    snap_fetched = _str_val(snap.get("fetched_at") if snap else None, default="unknown")

    ipv4_new, ipv4_removed, ipv4_unchanged = _diff(live_ipv4, snap_ipv4)
    ipv6_new, ipv6_removed, ipv6_unchanged = _diff(live_ipv6, snap_ipv6)

    total_changes = len(ipv4_new) + len(ipv4_removed) + len(ipv6_new) + len(ipv6_removed)
    is_stale = first_run or total_changes > 0
    status = "stale" if is_stale else "current"

    if not args.quiet:
        if args.json:
            etag_changed: bool = (
                (live_etag != snap_etag_val) if (live_etag and snap_etag_val) else first_run
            )
            print(
                json.dumps(
                    {
                        "status": status,
                        "etag_changed": etag_changed,
                        "fetched_at": fetched_at,
                        "ipv4": {
                            "new": ipv4_new,
                            "removed": ipv4_removed,
                            "unchanged": ipv4_unchanged,
                        },
                        "ipv6": {
                            "new": ipv6_new,
                            "removed": ipv6_removed,
                            "unchanged": ipv6_unchanged,
                        },
                    }
                )
            )
        else:
            etag_label: str
            if first_run:
                etag_label = "(first run -- no snapshot)"
            elif live_etag != snap_etag_val:
                etag_label = f"(etag: {snap_etag_val} -> {live_etag} CHANGED)"
            else:
                etag_label = f"(etag: {live_etag} unchanged)"

            print("Cloudflare IP Range Freshness Check")
            print(f"Fetched:  {fetched_at}")
            if first_run:
                print(f"Snapshot: {etag_label}")
            else:
                print(f"Snapshot: {snap_fetched} {etag_label}")
            print()

            ipv4_total = len(live_ipv4)
            print(f"IPv4 -- {ipv4_total} ranges total")
            print(f"  NEW ({len(ipv4_new)}):     {', '.join(ipv4_new) if ipv4_new else '(none)'}")
            ipv4_rm = ", ".join(ipv4_removed) if ipv4_removed else "(none)"
            print(f"  REMOVED ({len(ipv4_removed)}): {ipv4_rm}")
            print(f"  UNCHANGED:   {ipv4_unchanged}")
            print()

            ipv6_total = len(live_ipv6)
            print(f"IPv6 -- {ipv6_total} ranges total")
            print(f"  NEW ({len(ipv6_new)}):     {', '.join(ipv6_new) if ipv6_new else '(none)'}")
            ipv6_rm = ", ".join(ipv6_removed) if ipv6_removed else "(none)"
            print(f"  REMOVED ({len(ipv6_removed)}): {ipv6_rm}")
            print(f"  UNCHANGED:   {ipv6_unchanged}")
            print()

            if is_stale:
                print(f"Status: STALE -- {total_changes} change(s) detected")
                print("Run with --update to refresh snapshot.")
            else:
                print("Status: CURRENT -- no changes detected")

    if args.update:
        new_snap: dict[str, object] = {
            "fetched_at": fetched_at,
            "etag": live_etag,
            "ipv4_cidrs": live_ipv4,
            "ipv6_cidrs": live_ipv6,
        }
        try:
            _write_snapshot(snapshot_path, new_snap)
        except OSError as exc:
            print(f"ERROR: failed to write snapshot to {snapshot_path}: {exc}", file=sys.stderr)
            return _shared.EXIT_USAGE_ERROR

    return _shared.EXIT_FAILURE if is_stale else _shared.EXIT_OK
