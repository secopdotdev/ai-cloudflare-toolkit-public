"""cli/dns.py — `cft dns` noun: `list`, `create`, `update` and `delete` verbs.

Wraps `cloudflare_toolkit.dns.CloudflareClient`. `update` and `delete` act on one record, picked
by exact name, type and (when several share both) current content.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from cloudflare_toolkit.cli import _shared
from cloudflare_toolkit.dns import CloudflareClient

# S105 is a false positive: this names a flag in stderr copy, not a credential.
_NO_TOKEN = (
    "ERROR: no token available — provide --token/--token-stdin or store credentials first."  # noqa: S105
)


def register(subparsers: _shared.SubParsersAction) -> None:
    """Register the `dns` noun and its verbs on the top-level subparsers."""
    parser = subparsers.add_parser(
        "dns",
        name_line="cft dns - manage Cloudflare DNS records",
        what_when=(
            "Lists, creates, updates, and deletes DNS records for a Cloudflare zone. Reach "
            "for this noun whenever a script needs to read or change DNS state."
        ),
        examples=["cft dns list --fqdn example.com"],
    )
    verb_subparsers = parser.add_subparsers(dest="verb", required=True)
    _register_list(verb_subparsers)
    _register_create(verb_subparsers)
    _register_update(verb_subparsers)
    _register_delete(verb_subparsers)


def _register_list(verb_subparsers: _shared.SubParsersAction) -> None:
    parser = verb_subparsers.add_parser(
        "list",
        name_line="cft dns list - list DNS records for a zone",
        what_when=(
            "Lists every DNS record in the zone for the given domain, grouped by "
            "subdomain and record type. Reach for this before creating or deleting "
            "a record, to confirm current zone state."
        ),
        examples=[
            "cft dns list --fqdn example.com",
            "cft dns list --fqdn example.com --json",
        ],
    )
    parser.add_argument(
        "--fqdn",
        required=True,
        metavar="FQDN",
        help="Domain to list DNS records for (required, no default).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print one JSON object per subdomain instead of a table (default: off).",
    )
    _shared.add_common_credential_args(parser, purpose="CLOUDFLARE_API_TOKEN")
    parser.set_defaults(func=_cmd_list)


def _cmd_list(args: argparse.Namespace) -> int:
    """Resolve a token, list the zone's DNS records, and print them."""
    token = _shared.resolve_cli_token(args)
    if token is None:
        print(_NO_TOKEN, file=sys.stderr)
        return _shared.EXIT_USAGE_ERROR

    client = CloudflareClient(token)
    zone_id = client.get_zone_id(args.fqdn)
    records = client.get_dns_records(zone_id, args.fqdn)

    if args.json:
        for sub, types in records.items():
            print(json.dumps({"name": sub, "types": types}))
    else:
        width = max((len(sub) for sub in records), default=0)
        for sub, types in records.items():
            print(f"{sub:<{width}}  {', '.join(types)}")

    return _shared.EXIT_OK


def _register_create(verb_subparsers: _shared.SubParsersAction) -> None:
    parser = verb_subparsers.add_parser(
        "create",
        name_line="cft dns create - create a CNAME, A or AAAA record",
        what_when=(
            "Creates a new record in the zone for the given domain, pointing "
            "at the given target, with --yes. Use this to add a subdomain without "
            "touching the Cloudflare dashboard."
        ),
        examples=[
            "cft dns create --fqdn app.example.com --target lb.example.com --yes",
            "cft dns create --fqdn app.example.com --type A --target 192.0.2.1 --no-proxied --yes",
        ],
    )
    parser.add_argument(
        "--fqdn",
        required=True,
        metavar="FQDN",
        help="Full record name to create (required, no default).",
    )
    parser.add_argument(
        "--type",
        type=str.upper,
        choices=("CNAME", "A", "AAAA"),
        default="CNAME",
        help="Record type (default: CNAME).",
    )
    parser.add_argument(
        "--target",
        required=True,
        metavar="TARGET",
        help="Hostname or address the record points to (required, no default).",
    )
    parser.add_argument(
        "--proxied",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Whether the record is proxied through Cloudflare (default: proxied).",
    )
    parser.add_argument(
        "--ttl", type=int, default=1, metavar="SECONDS", help="TTL; 1 is automatic (default: 1)."
    )
    _shared.add_yes_arg(parser)
    _shared.add_common_credential_args(parser, purpose="CLOUDFLARE_API_TOKEN")
    parser.set_defaults(func=_cmd_create)


def _cmd_create(args: argparse.Namespace) -> int:
    """Resolve a token, create the record, and print its record id."""
    token = _shared.resolve_cli_token(args)
    if token is None:
        print(_NO_TOKEN, file=sys.stderr)
        return _shared.EXIT_USAGE_ERROR

    client = CloudflareClient(token)
    zone_id, zone = client.find_zone(args.fqdn)
    stop = _shared.write_gate(
        args,
        f"create {args.type} {args.fqdn} -> {args.target} "
        f"(proxied={args.proxied}) in zone {zone} ({zone_id})",
    )
    if stop is not None:
        return stop
    resp = client.create_record(
        zone_id, args.type, args.fqdn, args.target, proxied=args.proxied, ttl=args.ttl
    )
    if not resp.get("success"):
        raise RuntimeError(f"Failed to create {args.type} record: {resp.get('errors')}")
    print(resp["result"]["id"])
    return _shared.EXIT_OK


def _add_selector_args(parser: argparse.ArgumentParser) -> None:
    """The arguments that pick the one record `update` and `delete` act on."""
    parser.add_argument(
        "--fqdn",
        required=True,
        metavar="FQDN",
        help="Exact record name (required, no default).",
    )
    parser.add_argument(
        "--type",
        type=str.upper,
        default="CNAME",
        metavar="TYPE",
        help="Record type (default: CNAME).",
    )
    parser.add_argument(
        "--content",
        metavar="VALUE",
        help="Current value, to pick one of several records (default: any).",
    )


def _register_update(verb_subparsers: _shared.SubParsersAction) -> None:
    parser = verb_subparsers.add_parser(
        "update",
        name_line="cft dns update - change one record in place",
        what_when=(
            "Changes the value, proxying, TTL or comment of one existing record, "
            "leaving the rest of it. Refuses when several records match. To change a "
            "record's type, delete it and create the new one."
        ),
        examples=[
            "cft dns update --fqdn app.example.com --target lb2.example.com --yes",
            "cft dns update --fqdn example.com --type A --content 192.0.2.1 --no-proxied --yes",
        ],
    )
    _add_selector_args(parser)
    parser.add_argument("--target", metavar="TARGET", help="New value (default: unchanged).")
    parser.add_argument(
        "--proxied",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Proxy through Cloudflare or not (default: unchanged).",
    )
    parser.add_argument(
        "--ttl", type=int, metavar="SECONDS", help="New TTL; 1 is automatic (default: unchanged)."
    )
    parser.add_argument("--comment", metavar="TEXT", help="New comment (default: unchanged).")
    _shared.add_yes_arg(parser)
    _shared.add_common_credential_args(parser, purpose="CLOUDFLARE_API_TOKEN")
    parser.set_defaults(func=_cmd_update)


def _one_record(
    client: CloudflareClient, args: argparse.Namespace
) -> tuple[str, dict[str, Any] | None]:
    """`(zone_id, the one matching record)`; `None` after saying why there is not exactly one."""
    zone_id = client.find_zone_id(args.fqdn)
    records = client.find_dns_records(zone_id, args.fqdn, args.type)
    if args.content is not None:
        records = [r for r in records if r.get("content") == args.content]
    if len(records) == 1:
        return zone_id, records[0]
    if not records:
        wanted = "" if args.content is None else f" with content {args.content!r}"
        print(f"ERROR: no {args.type} record found for {args.fqdn!r}{wanted}", file=sys.stderr)
    else:
        values = ", ".join(repr(r.get("content")) for r in records)
        print(
            f"ERROR: {len(records)} {args.type} records for {args.fqdn!r}; "
            f"pick one with --content: {values}",
            file=sys.stderr,
        )
    return zone_id, None


def _cmd_update(args: argparse.Namespace) -> int:
    """Resolve a token, find the one record, and PATCH the fields asked for."""
    asked = {
        "content": args.target,
        "proxied": args.proxied,
        "ttl": args.ttl,
        "comment": args.comment,
    }
    changes = {key: value for key, value in asked.items() if value is not None}
    if not changes:
        print("ERROR: give --target, --proxied, --ttl or --comment", file=sys.stderr)
        return _shared.EXIT_USAGE_ERROR
    token = _shared.resolve_cli_token(args)
    if token is None:
        print(_NO_TOKEN, file=sys.stderr)
        return _shared.EXIT_USAGE_ERROR

    client = CloudflareClient(token)
    zone_id, record = _one_record(client, args)
    if record is None:
        return _shared.EXIT_FAILURE
    if all(record.get(key) == value for key, value in changes.items()):
        print(f"record {record['id']} already as requested; nothing written")
        return _shared.EXIT_OK
    before = {key: record.get(key) for key in changes}
    stop = _shared.write_gate(
        args,
        f"update {args.type} {args.fqdn} (record {record['id']}) in zone {zone_id}: "
        f"{before} -> {changes}",
    )
    if stop is not None:
        return stop
    resp = client.update_dns_record(zone_id, record["id"], changes)
    if not resp.get("success"):
        raise RuntimeError(f"Failed to update record: {resp.get('errors')}")
    print(record["id"])
    return _shared.EXIT_OK


def _register_delete(verb_subparsers: _shared.SubParsersAction) -> None:
    parser = verb_subparsers.add_parser(
        "delete",
        name_line="cft dns delete - delete one DNS record",
        what_when=(
            "Deletes the record with the given exact name and type from its zone. "
            "Refuses when several records match. Needs --yes."
        ),
        examples=[
            "cft dns delete --fqdn app.example.com --yes",
            "cft dns delete --fqdn app.example.com --type A --content 192.0.2.1 --yes",
        ],
    )
    _add_selector_args(parser)
    _shared.add_yes_arg(parser)
    _shared.add_common_credential_args(parser, purpose="CLOUDFLARE_API_TOKEN")
    parser.set_defaults(func=_cmd_delete)


def _cmd_delete(args: argparse.Namespace) -> int:
    """Resolve a token, find the one matching record, and delete it."""
    token = _shared.resolve_cli_token(args)
    if token is None:
        print(_NO_TOKEN, file=sys.stderr)
        return _shared.EXIT_USAGE_ERROR

    client = CloudflareClient(token)
    zone_id, record = _one_record(client, args)
    if record is None:
        return _shared.EXIT_FAILURE
    stop = _shared.write_gate(
        args,
        f"delete {args.type} {args.fqdn} -> {record.get('content')} "
        f"(record {record['id']}) in zone {zone_id}",
    )
    if stop is not None:
        return stop
    resp = client.delete_dns_record(zone_id, record["id"])
    if resp.get("success") is False:
        raise RuntimeError(f"Failed to delete record: {resp.get('errors')}")
    return _shared.EXIT_OK
