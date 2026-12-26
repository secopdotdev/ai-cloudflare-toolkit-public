"""cli/hsts.py — `cft hsts` noun: `apply` and `disable` verbs.

`apply` wraps `cloudflare_toolkit.hsts.apply_hsts`, which prints its own success/no-op message
and 403-permission guidance. Both verbs write only with `--yes`.
"""
from __future__ import annotations

import argparse
import sys

from cloudflare_toolkit.cli import _shared
from cloudflare_toolkit.hsts import HSTS_DISABLED, apply_hsts, disable_hsts, read_hsts


def register(subparsers: _shared.SubParsersAction) -> None:
    """Register the `hsts` noun and its verbs on the top-level subparsers."""
    parser = subparsers.add_parser(
        "hsts",
        name_line="cft hsts - Cloudflare HSTS policy operations",
        what_when=(
            "Applies the toolkit's standard HSTS policy to a zone, or turns HSTS off. "
            "Reach for this noun to bring a new zone's HSTS header in line with that "
            "policy."
        ),
        examples=["cft hsts apply --fqdn example.com"],
    )
    verb_subparsers = parser.add_subparsers(dest="verb", required=True)
    _register_apply(verb_subparsers)
    _register_disable(verb_subparsers)


def _register_apply(verb_subparsers: _shared.SubParsersAction) -> None:
    parser = verb_subparsers.add_parser(
        "apply",
        name_line="cft hsts apply - apply the standard HSTS policy to a zone",
        what_when=(
            "Sets the HSTS policy of the whole zone holding FQDN to the toolkit's target "
            "(6-month max-age, includeSubDomains, nosniff, no preload), with --yes, and only "
            "if it differs. A stronger policy is left alone unless --allow-downgrade."
        ),
        examples=[
            "cft hsts apply --fqdn example.com --dry-run",
            "cft hsts apply --fqdn example.com --yes",
        ],
    )
    parser.add_argument(
        "--fqdn",
        required=True,
        metavar="FQDN",
        help="Domain whose zone HSTS policy should be applied to (required, no default).",
    )
    parser.add_argument(
        "--allow-downgrade",
        action="store_true",
        help="Allow lowering max-age or dropping preload or includeSubDomains (default: off).",
    )
    _shared.add_yes_arg(parser)
    _shared.add_common_credential_args(parser, purpose="CLOUDFLARE_API_TOKEN")
    parser.set_defaults(func=_cmd_apply)


def _cmd_apply(args: argparse.Namespace) -> int:
    """Resolve a token and apply the standard HSTS policy to the zone."""
    token = _shared.resolve_cli_token(args)
    if token is None:
        print(
            "ERROR: no token available — provide --token/--token-stdin or "
            "store credentials first.",
            file=sys.stderr,
        )
        return _shared.EXIT_USAGE_ERROR

    refused: list[int] = []

    def approve(action: str) -> bool:
        stop = _shared.write_gate(args, action)
        if stop is not None:
            refused.append(stop)
        return stop is None

    apply_hsts(token, args.fqdn, allow_downgrade=args.allow_downgrade, approve=approve)
    return refused[0] if refused else _shared.EXIT_OK


def _register_disable(verb_subparsers: _shared.SubParsersAction) -> None:
    parser = verb_subparsers.add_parser(
        "disable",
        name_line="cft hsts disable - turn a zone's HSTS header off",
        what_when=(
            "Shows the zone's current HSTS policy and, with --yes, disables it "
            "(max-age 0, no subdomains, no nosniff, no preload). Browsers that already "
            "cached the policy keep it until their max-age runs out."
        ),
        examples=[
            "cft hsts disable --fqdn example.com --dry-run",
            "cft hsts disable --fqdn example.com --yes",
        ],
    )
    parser.add_argument(
        "--fqdn",
        required=True,
        metavar="FQDN",
        help="Domain whose zone HSTS policy should be disabled (required, no default).",
    )
    _shared.add_yes_arg(parser)
    _shared.add_common_credential_args(parser, purpose="CLOUDFLARE_API_TOKEN")
    parser.set_defaults(func=_cmd_disable)


def _cmd_disable(args: argparse.Namespace) -> int:
    """Read the zone's HSTS policy and disable it."""
    token = _shared.resolve_cli_token(args)
    if token is None:
        print(
            "ERROR: no token available — provide --token/--token-stdin or "
            "store credentials first.",
            file=sys.stderr,
        )
        return _shared.EXIT_USAGE_ERROR

    zone_id, current = read_hsts(token, args.fqdn)
    if current.get("enabled") is False:
        print(f"HSTS already disabled in zone {zone_id}")
        return _shared.EXIT_OK
    stop = _shared.write_gate(args, f"disable HSTS in zone {zone_id}: {current} -> {HSTS_DISABLED}")
    if stop is not None:
        return stop
    disable_hsts(token, zone_id)
    print(f"HSTS disabled in zone {zone_id}")
    return _shared.EXIT_OK
