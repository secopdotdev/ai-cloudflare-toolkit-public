"""cli/firewall.py — `cft firewall` noun: `digest` and `ingest` verbs.

`digest` is a ranked analyst-review report of recent firewall events. `ingest` is a thin
wrapper around `cloudflare_toolkit.firewall.fetch_events`.
"""
from __future__ import annotations

import argparse
import datetime
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from cloudflare_toolkit._http import api_graphql, resolve_zone_id
from cloudflare_toolkit.cli import _shared
from cloudflare_toolkit.firewall import (
    _GRAPHQL_QUERY,  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    events_from_response,
    fetch_events,
)

_MAX_HOURS = 23
_THREAT_ACTIONS = frozenset({"block", "challenge", "jschallenge", "managed_challenge"})


def _hours(value: str) -> int:
    """argparse type for `--hours`: an empty window would read as a quiet zone."""
    hours = int(value)
    if hours < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return hours


def register(subparsers: _shared.SubParsersAction) -> None:
    """Register the `firewall` noun and its verbs on the top-level subparsers."""
    parser = subparsers.add_parser(
        "firewall",
        name_line="cft firewall - Cloudflare firewall event operations",
        what_when=(
            "Fetches and reports on Cloudflare firewall events for a zone. Reach "
            "for this noun for both ad hoc security review and cron-driven "
            "ingestion of firewall events into a local log."
        ),
        examples=["cft firewall digest --fqdn example.com"],
    )
    verb_subparsers = parser.add_subparsers(dest="verb", required=True)
    _register_digest(verb_subparsers)
    _register_ingest(verb_subparsers)


def _register_digest(verb_subparsers: _shared.SubParsersAction) -> None:
    parser = verb_subparsers.add_parser(
        "digest",
        name_line="cft firewall digest - ranked analyst digest of firewall events",
        what_when=(
            "Fetches firewall events for the zone over the last N hours (max 23) "
            "and prints a ranked digest of top actions, source IPs, rules, paths, "
            "and countries. Use this for ad hoc security review, not automated "
            "ingestion."
        ),
        examples=[
            "cft firewall digest --fqdn example.com",
            "cft firewall digest --fqdn example.com --hours 6 --top 5",
        ],
    )
    parser.add_argument(
        "--fqdn",
        required=True,
        metavar="FQDN",
        help="Apex domain to fetch firewall events for (required, no default).",
    )
    parser.add_argument(
        "--hours",
        type=_hours,
        default=_MAX_HOURS,
        metavar="N",
        help=f"Lookback window in hours (default: {_MAX_HOURS}, max: {_MAX_HOURS}).",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=10,
        metavar="N",
        help="Number of entries printed per digest category (default: 10).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print one JSON line per raw event instead of the digest (default: off).",
    )
    _shared.add_common_credential_args(parser, purpose="CLOUDFLARE_API_TOKEN")
    parser.set_defaults(func=_cmd_digest)


def _register_ingest(verb_subparsers: _shared.SubParsersAction) -> None:
    parser = verb_subparsers.add_parser(
        "ingest",
        name_line="cft firewall ingest - append new firewall events to a local NDJSON log",
        what_when=(
            "Fetches firewall events newer than the last recorded cursor and "
            "appends them as NDJSON to a log file, persisting the cursor for the "
            "next run. Use this for cron-driven ingestion, not ad hoc review. "
            "Writes at once: it has no confirmation flag."
        ),
        examples=[
            "cft firewall ingest --fqdn example.com",
            "cft firewall ingest --fqdn example.com "
            "--log-path /var/log/cloudflare/events.log "
            "--state-path /var/lib/cloudflare/state.json",
        ],
    )
    parser.add_argument(
        "--fqdn",
        required=True,
        metavar="FQDN",
        help="Apex domain to fetch firewall events for (required, no default).",
    )
    parser.add_argument(
        "--log-path",
        type=Path,
        default=Path.home() / ".cloudflare" / "firewall-events.log",
        metavar="PATH",
        help="NDJSON log file to append events to (default: ~/.cloudflare/firewall-events.log).",
    )
    parser.add_argument(
        "--state-path",
        type=Path,
        default=Path.home() / ".cloudflare" / "firewall-state.json",
        metavar="PATH",
        help="Cursor-state JSON file (default: ~/.cloudflare/firewall-state.json).",
    )
    _shared.add_common_credential_args(parser, purpose="CLOUDFLARE_API_TOKEN")
    parser.set_defaults(func=_cmd_ingest)


def _no_token_error() -> int:
    print(
        "ERROR: no token available — provide --token/--token-stdin or "
        "store credentials first.",
        file=sys.stderr,
    )
    return _shared.EXIT_USAGE_ERROR


def _fetch_events(token: str, fqdn: str, hours: int) -> list[dict[str, Any]]:
    zone_id = resolve_zone_id(token, fqdn)
    utcnow = datetime.datetime.now(datetime.UTC)
    dt_lt = utcnow.strftime("%Y-%m-%dT%H:%M:%SZ")
    dt_gt = (utcnow - datetime.timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")

    result = api_graphql(
        token,
        _GRAPHQL_QUERY,
        {"zoneTag": zone_id, "datetimeGt": dt_gt, "datetimeLt": dt_lt},
    )

    return events_from_response(result, fqdn, zone_id)


def _print_digest(events: list[dict[str, Any]], fqdn: str, hours: int, top: int) -> None:
    total = len(events)
    print(f"Cloudflare Threat Digest — {fqdn} — last {hours}h — {total} events")
    print()

    action_counts: Counter[str] = Counter(str(e.get("action") or "") for e in events)
    if action_counts:
        print("TOP ACTIONS")
        for action, count in action_counts.most_common():
            pct = count / total * 100
            print(f"  {action:<16} {count:>4}  ({pct:.1f}%)")
        print()

    threat_events: list[dict[str, Any]] = [
        e for e in events if e.get("action") in _THREAT_ACTIONS
    ]

    ip_info: dict[str, tuple[int, str, str]] = {}
    for e in threat_events:
        ip: str = e.get("clientIP", "") or ""
        if not ip:
            continue
        country: str = e.get("clientCountryName", "") or ""
        action_name: str = e.get("action", "") or ""
        if ip in ip_info:
            prev_count, prev_country, prev_action = ip_info[ip]
            ip_info[ip] = (prev_count + 1, prev_country or country, prev_action or action_name)
        else:
            ip_info[ip] = (1, country, action_name)

    if ip_info:
        sorted_ips = sorted(ip_info.items(), key=lambda kv: kv[1][0], reverse=True)
        print("TOP SOURCE IPs (blocked/challenged)")
        for ip, (count, country, action_name) in sorted_ips[:top]:
            print(f"  {ip:<22} {count:>4} events  {country:<4} {action_name}")
        print()

    rule_counts: Counter[str] = Counter(
        str(e.get("ruleId") or "") for e in events if e.get("ruleId")
    )
    if rule_counts:
        print("TOP RULES TRIGGERED")
        for rule_id, count in rule_counts.most_common(top):
            print(f"  {rule_id:<24} {count:>4} events")
        print()

    path_counts: Counter[str] = Counter(
        str(e.get("clientRequestPath") or "") for e in events if e.get("clientRequestPath")
    )
    if path_counts:
        print("TOP PATHS")
        for path, count in path_counts.most_common(top):
            print(f"  {path:<32} {count:>4} events")
        print()

    country_counts: Counter[str] = Counter(
        str(e.get("clientCountryName") or "") for e in events if e.get("clientCountryName")
    )
    if country_counts:
        print("TOP COUNTRIES")
        for country, count in country_counts.most_common(top):
            print(f"  {country:<4} {count:>4} events")


def _cmd_digest(args: argparse.Namespace) -> int:
    """Resolve a token, fetch firewall events, and print the ranked digest (or NDJSON)."""
    token = _shared.resolve_cli_token(args)
    if token is None:
        return _no_token_error()

    hours = args.hours
    if hours > _MAX_HOURS:
        print(
            f"WARNING: --hours {hours} exceeds max {_MAX_HOURS}; clamped to {_MAX_HOURS}",
            file=sys.stderr,
        )
        hours = _MAX_HOURS

    events = _fetch_events(token, args.fqdn, hours)

    if not events:
        print(
            "No events in window — zone may be quiet or token lacks Analytics Read.",
            file=sys.stderr,  # stdout stays empty, so `--json` output is only JSON
        )
        return _shared.EXIT_OK

    if args.json:
        for event in events:
            print(json.dumps(event))
        return _shared.EXIT_OK

    _print_digest(events, args.fqdn, hours, args.top)
    return _shared.EXIT_OK


def _cmd_ingest(args: argparse.Namespace) -> int:
    """Resolve a token, delegate to `firewall.fetch_events`, and print the count fetched."""
    token = _shared.resolve_cli_token(args)
    if token is None:
        return _no_token_error()
    if args.dry_run:  # after the token: a dry run fails where the real run would
        print(
            f"[dry-run] would fetch firewall events for {args.fqdn}, append them to "
            f"{args.log_path} and advance {args.state_path}"
        )
        return _shared.EXIT_OK

    n = fetch_events(token, args.fqdn, args.log_path, args.state_path)
    print(f"Fetched {n} events")
    return _shared.EXIT_OK
