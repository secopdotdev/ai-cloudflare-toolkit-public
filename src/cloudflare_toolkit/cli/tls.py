"""cli/tls.py — `cft tls` noun: `status`, `provision`, `plan`, `apply` and `disable` verbs.

Zone-level upload+enable, status and disable, and per-hostname plan/apply/status, over the
`cloudflare_toolkit.origin_tls` functions.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from cloudflare_toolkit._http import api_get, resolve_zone, resolve_zone_id
from cloudflare_toolkit.cli import _shared
from cloudflare_toolkit.origin_tls import (
    DEFAULT_APPROVAL_KEY,
    DEFAULT_TOKEN_KEYS,
    ensure_origin_pull,
    get_aop_enabled,
    list_client_certs,
    run_hostname_status,
    run_plan_apply,
    set_aop_enabled,
)


def register(subparsers: _shared.SubParsersAction) -> None:
    """Register the `tls` noun and its verbs on the top-level subparsers."""
    parser = subparsers.add_parser(
        "tls",
        name_line="cft tls - Cloudflare Authenticated Origin Pulls (AOP) operations",
        what_when=(
            "Reports and provisions zone-level Authenticated Origin Pulls "
            "(AOP) client certificates. Reach for this noun to lock down an "
            "origin so it only accepts Cloudflare-authenticated requests."
        ),
        examples=[
            "cft tls status --fqdn example.com",
            "cft tls plan --fqdn example.com --cert-file cf-client.pem "
            "--expected-zone example.com --hostname app.example.com",
        ],
    )
    verb_subparsers = parser.add_subparsers(dest="verb", required=True)
    _register_status(verb_subparsers)
    _register_provision(verb_subparsers)
    _register_plan(verb_subparsers)
    _register_apply(verb_subparsers)
    _register_disable(verb_subparsers)


def _register_disable(verb_subparsers: _shared.SubParsersAction) -> None:
    parser = verb_subparsers.add_parser(
        "disable",
        name_line="cft tls disable - turn zone-level origin-pull enforcement off",
        what_when=(
            "Turns zone-level Authenticated Origin Pulls off for the whole zone "
            "holding FQDN, with --yes: the rollback when an origin starts refusing "
            "Cloudflare. Deletes no certificate, and leaves per-hostname "
            "associations as they are."
        ),
        examples=[
            "cft tls disable --fqdn example.com --dry-run",
            "cft tls disable --fqdn example.com --yes",
        ],
    )
    parser.add_argument(
        "--fqdn",
        required=True,
        metavar="FQDN",
        help="Domain whose zone should stop enforcing origin pull (required, no default).",
    )
    _shared.add_yes_arg(parser)
    _shared.add_common_credential_args(parser, purpose="CLOUDFLARE_API_TOKEN")
    parser.set_defaults(func=_cmd_disable)


def _cmd_disable(args: argparse.Namespace) -> int:
    """Turn zone-level AOP off; with --dry-run only report the current setting."""
    token = _shared.resolve_cli_token(args, token_keys=DEFAULT_TOKEN_KEYS)
    if token is None:
        print(
            "ERROR: no token available — provide --token/--token-stdin or "
            "store credentials first.",
            file=sys.stderr,
        )
        return _shared.EXIT_USAGE_ERROR

    zone_id, zone = resolve_zone(token, args.fqdn)
    if args.dry_run:
        print(
            json.dumps(
                {
                    "dry_run": True,
                    "zone_id": zone_id,
                    "zone": zone,
                    "aop_enabled": get_aop_enabled(token, zone_id),
                    "would_set_aop_enabled": False,
                }
            )
        )
        return _shared.EXIT_OK
    stop = _shared.write_gate(
        args, f"turn zone-level origin pull off for all of zone {zone} ({zone_id})"
    )
    if stop is not None:
        return stop
    enabled = set_aop_enabled(token, zone_id, False)
    print(json.dumps({"zone_id": zone_id, "zone": zone, "aop_enabled": enabled}))
    if enabled:
        print("ERROR: origin pull is still enabled after the disable request.", file=sys.stderr)
        return _shared.EXIT_FAILURE
    return _shared.EXIT_OK


def _register_status(verb_subparsers: _shared.SubParsersAction) -> None:
    parser = verb_subparsers.add_parser(
        "status",
        name_line="cft tls status - report origin-pull certs and AOP state",
        what_when=(
            "Reports the zone's uploaded origin-pull client certificates and "
            "whether Authenticated Origin Pulls is enabled. With --hostname, "
            "instead confirms per-hostname AOP: hostnames_enabled is true only "
            "when every listed hostname is enabled with our cert. Read-only — "
            "makes no changes."
        ),
        examples=[
            "cft tls status --fqdn example.com",
            "cft tls status --fqdn example.com --expected-zone example.com "
            "--hostname app.example.com --hostname auth.example.com",
        ],
    )
    parser.add_argument(
        "--fqdn",
        required=True,
        metavar="FQDN",
        help="Domain whose zone AOP status should be reported (required, no default).",
    )
    parser.add_argument(
        "--hostname",
        action="append",
        metavar="HOST",
        help="Per-hostname mode: hostname to confirm (repeatable; default: none, "
        "zone-level report).",
    )
    parser.add_argument(
        "--expected-zone",
        metavar="NAME",
        help="Zone name you expect FQDN to resolve to; required with --hostname "
        "(default: none).",
    )
    parser.add_argument(
        "--cert-file",
        metavar="PATH",
        help="Per-hostname mode: local PEM cert that hostnames must be bound to "
        "(default: match any cert whose CN is ours).",
    )
    _shared.add_common_credential_args(parser, purpose="CLOUDFLARE_API_TOKEN")
    parser.set_defaults(func=_cmd_status)


def _cmd_status(args: argparse.Namespace) -> int:
    """Print zone-level certs + AOP state as JSON, or per-hostname state with --hostname."""
    token = _shared.resolve_cli_token(args, token_keys=DEFAULT_TOKEN_KEYS)
    if token is None:
        print(
            "ERROR: no token available — provide --token/--token-stdin or "
            "store credentials first.",
            file=sys.stderr,
        )
        return _shared.EXIT_USAGE_ERROR

    if args.hostname:
        return run_hostname_status(
            token,
            fqdn=args.fqdn,
            raw_hostnames=args.hostname,
            expected_zone=args.expected_zone,
            cert_file=args.cert_file,
        )

    zone_id = resolve_zone_id(token, args.fqdn)
    certs = list_client_certs(token, zone_id)
    settings = api_get(token, f"/zones/{zone_id}/origin_tls_client_auth/settings")
    result: dict[str, Any] = settings.get("result") or {}
    if "enabled" not in result:
        raise RuntimeError(f"AOP settings read failed: {settings.get('errors') or 'no value'}")
    print(
        json.dumps(
            {
                "zone_id": zone_id,
                "cert_ids": [c.get("id") for c in certs],
                "aop_enabled": result["enabled"],
            }
        )
    )
    return _shared.EXIT_OK


def _register_provision(verb_subparsers: _shared.SubParsersAction) -> None:
    parser = verb_subparsers.add_parser(
        "provision",
        name_line="cft tls provision - upload an origin-pull cert and optionally enable AOP",
        what_when=(
            "With --yes, idempotently uploads a client certificate and its private "
            "key to the zone holding FQDN (skips upload if an identical cert already "
            "exists) and optionally enables Authenticated Origin Pulls for that "
            "whole zone. Only a certificate with subject CN `FQDN origin pull` is "
            "taken for ours and removed on rotation."
        ),
        examples=[
            "cft tls provision --fqdn example.com --cert-file cf-client.pem "
            "--key-file cf-client.key --enable --yes",
            "cft tls provision --fqdn example.com --cert-file cf-client.pem "
            "--key-file cf-client.key --dry-run",
        ],
    )
    parser.add_argument(
        "--fqdn",
        required=True,
        metavar="FQDN",
        help="Domain whose zone should receive the origin-pull cert (required, no default).",
    )
    parser.add_argument(
        "--cert-file",
        required=True,
        metavar="PATH",
        help="PEM client certificate to upload (required, no default).",
    )
    parser.add_argument(
        "--key-file",
        required=True,
        metavar="PATH",
        help="PEM private key for the client certificate (required, no default).",
    )
    parser.add_argument(
        "--enable",
        action="store_true",
        help="Enable zone-level AOP after upload; our older certs are removed only with "
        "this, once the new cert is active (default: off).",
    )
    _shared.add_yes_arg(parser)
    _shared.add_common_credential_args(parser, purpose="CLOUDFLARE_API_TOKEN")
    parser.set_defaults(func=_cmd_provision)


def _cmd_provision(args: argparse.Namespace) -> int:
    """Resolve a token, upload the cert (idempotently), and optionally enable AOP."""
    token = _shared.resolve_cli_token(args, token_keys=DEFAULT_TOKEN_KEYS)
    if token is None:
        print(
            "ERROR: no token available — provide --token/--token-stdin or "
            "store credentials first.",
            file=sys.stderr,
        )
        return _shared.EXIT_USAGE_ERROR

    cert_pem = Path(args.cert_file).read_text(encoding="utf-8")
    key_pem = Path(args.key_file).read_text(encoding="utf-8")
    if not args.dry_run and not args.yes:
        zone_id, zone = resolve_zone(token, args.fqdn)
        enabling = " and turn origin pull on for the whole zone" if args.enable else ""
        print(
            f"ERROR: nothing written; pass --yes to upload the certificate and key to "
            f"zone {zone} ({zone_id}){enabling}",
            file=sys.stderr,
        )
        return _shared.EXIT_USAGE_ERROR
    result = ensure_origin_pull(
        token, args.fqdn, cert_pem, key_pem, enable=args.enable, dry_run=args.dry_run
    )
    print(json.dumps(result))
    return _shared.EXIT_OK


def _add_plan_apply_args(parser: argparse.ArgumentParser, *, apply: bool) -> None:
    parser.add_argument(
        "--fqdn",
        required=True,
        metavar="FQDN",
        help="Any hostname in the target zone; its CN-matching cert is `FQDN origin pull` "
        "(required, no default).",
    )
    parser.add_argument(
        "--cert-file",
        required=True,
        metavar="PATH",
        help="PEM client certificate the hostnames should be bound to (required, no default).",
    )
    if apply:
        parser.add_argument(
            "--key-file",
            required=True,
            metavar="PATH",
            help="PEM private key for the client certificate (required, no default).",
        )
    parser.add_argument(
        "--hostname",
        action="append",
        required=True,
        metavar="HOST",
        help="Hostname to associate (repeatable; required, no default).",
    )
    parser.add_argument(
        "--scan-hostname",
        action="append",
        metavar="HOST",
        help="Other hostname to check for a binding to a stale certificate of ours; apply "
        "voids it before deleting that certificate (repeatable; default: none).",
    )
    parser.add_argument(
        "--expected-zone",
        required=True,
        metavar="NAME",
        help="Zone name you expect FQDN to resolve to; a mismatch exits 1 "
        "(required, no default).",
    )
    if apply:
        parser.add_argument(
            "--plan-sha256",
            metavar="DIGEST",
            help="Approved plan digest from `cft tls plan` (default: read the key named "
            "by --approval-env-key from --env-path).",
        )
        parser.add_argument(
            "--approval-env-key",
            default=DEFAULT_APPROVAL_KEY,
            metavar="KEY",
            help="Env key holding the approved digest, cleared after one successful "
            f"apply (default: {DEFAULT_APPROVAL_KEY}).",
        )
    _shared.add_common_credential_args(parser, purpose="CLOUDFLARE_API_TOKEN")


def _register_plan(verb_subparsers: _shared.SubParsersAction) -> None:
    parser = verb_subparsers.add_parser(
        "plan",
        name_line="cft tls plan - read-only per-hostname AOP plan and digest",
        what_when=(
            "Prints what a per-hostname Authenticated Origin Pulls apply would "
            "upload, associate and delete, plus a SHA-256 digest of that plan "
            "to approve. Read-only — makes no changes."
        ),
        examples=[
            "cft tls plan --fqdn example.com --cert-file cf-client.pem "
            "--expected-zone example.com --hostname app.example.com",
        ],
    )
    _add_plan_apply_args(parser, apply=False)
    parser.set_defaults(func=_cmd_plan)


def _register_apply(verb_subparsers: _shared.SubParsersAction) -> None:
    parser = verb_subparsers.add_parser(
        "apply",
        name_line="cft tls apply - apply an approved per-hostname AOP plan",
        what_when=(
            "Re-plans, and writes (upload, associate, verify, then delete stale "
            "certs once every hostname reports the new one active) only if the "
            "fresh plan digest equals the approved one. "
            "Exit 3 means the plan was not approved and nothing was written; "
            "--dry-run stops after the approval check."
        ),
        examples=[
            "cft tls apply --fqdn example.com --cert-file cf-client.pem "
            "--key-file cf-client.key --expected-zone example.com "
            "--hostname app.example.com --plan-sha256 <digest>",
        ],
    )
    _add_plan_apply_args(parser, apply=True)
    parser.set_defaults(func=_cmd_apply)


def _run_plan_or_apply(args: argparse.Namespace, *, apply: bool) -> int:
    token = _shared.resolve_cli_token(args, token_keys=DEFAULT_TOKEN_KEYS)
    if token is None:
        print(
            "ERROR: no token available — provide --token/--token-stdin or "
            "store credentials first.",
            file=sys.stderr,
        )
        return _shared.EXIT_USAGE_ERROR
    return run_plan_apply(
        token,
        fqdn=args.fqdn,
        cert_file=args.cert_file,
        key_file=getattr(args, "key_file", None),
        raw_hostnames=args.hostname,
        raw_scan_hostnames=args.scan_hostname,
        expected_zone=args.expected_zone,
        apply=apply,
        plan_sha256=getattr(args, "plan_sha256", None),
        env_path=args.env_path,
        approval_env_key=getattr(args, "approval_env_key", DEFAULT_APPROVAL_KEY),
        dry_run=bool(args.dry_run),
    )


def _cmd_plan(args: argparse.Namespace) -> int:
    """Print the read-only per-hostname plan and its digest."""
    return _run_plan_or_apply(args, apply=False)


def _cmd_apply(args: argparse.Namespace) -> int:
    """Apply the per-hostname plan iff its digest is approved (exit 3 otherwise)."""
    return _run_plan_or_apply(args, apply=True)
