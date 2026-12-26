"""cli/token.py — `cft token` noun: `store`, `verify`, `audit` and `preflight` verbs."""
from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import urllib.error
from pathlib import Path
from typing import Any

from cloudflare_toolkit._http import api_get
from cloudflare_toolkit._token_input import resolve_token
from cloudflare_toolkit.cli import _shared
from cloudflare_toolkit.cred_store import (
    NOT_PERSISTENT_MESSAGE,
    EnvStore,
    ProcessEnvStore,
    backend_report,
    value_problem,
)
from cloudflare_toolkit.origin_tls import DEFAULT_TOKEN_KEYS
from cloudflare_toolkit.token_policy import (
    NOT_CHECKED,
    Permissions,
    accepted_names,
    not_before_problem,
    read_permissions,
    token_read_name,
)

REQUIRED_SCOPES: dict[str, list[str]] = {
    "dns":      ["Zone Read", "DNS Write"],
    "firewall": ["Zone Read", "Analytics Read"],
    "hsts":     ["Zone Read", "Zone Settings Write"],
    "aop":      ["Zone Read", "SSL and Certificates Write"],
}

_NO_TOKEN_MESSAGE = (
    # S105 below is a false positive: this names a flag in stderr copy, not a credential.
    "ERROR: no token available — provide --token/--token-stdin or "  # noqa: S105
    "store credentials first."
)


def register(subparsers: _shared.SubParsersAction) -> None:
    """Register the `token` noun and its verbs on the top-level subparsers."""
    parser = subparsers.add_parser(
        "token",
        name_line="cft token - Cloudflare credential/token operations",
        what_when=(
            "Stores, verifies, audits, and pre-flights Cloudflare API credentials. "
            "Reach for this noun for anything involving the token itself, "
            "rather than a zone resource."
        ),
        examples=["cft token verify", "cft token audit"],
    )
    verb_subparsers = parser.add_subparsers(dest="verb", required=True)
    _register_store(verb_subparsers)
    _register_verify(verb_subparsers)
    _register_audit(verb_subparsers)
    _register_preflight(verb_subparsers)


# ── store ────────────────────────────────────────────────────────────────────

def _register_store(verb_subparsers: _shared.SubParsersAction) -> None:
    parser = verb_subparsers.add_parser(
        "store",
        name_line="cft token store - store a Cloudflare API token and zone id",
        what_when=(
            "Stores CLOUDFLARE_API_TOKEN and CLOUDFLARE_ZONE_ID in the configured "
            "credential store. The token must be supplied directly via "
            "--token/--token-stdin — this verb never reads from the store, since "
            "the store is what it writes to. Writes at once: it has no confirmation flag."
        ),
        examples=[
            'printf %s "$TOKEN" | cft token store --token-stdin --zone-id abc123',
            'printf %s "$TOKEN" | cft token store --token-stdin --zone-id abc123 --env-path .env',
        ],
    )
    parser.add_argument(
        "--zone-id",
        required=True,
        metavar="ZONE_ID",
        help="Cloudflare zone id to store (required, no default).",
    )
    _shared.add_common_credential_args(
        parser,
        purpose="CLOUDFLARE_API_TOKEN to store",
        default_note="none; --token or --token-stdin is required",
    )
    parser.set_defaults(func=_cmd_store)


def _cmd_store(args: argparse.Namespace) -> int:
    """Resolve a token from --token/--token-stdin only, then store it and the zone id.

    Uses `resolve_token` directly (flag/stdin only), NOT `resolve_cli_token` —
    this verb must never read-then-write the same credential key.
    """
    try:
        token = resolve_token(args)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return _shared.EXIT_USAGE_ERROR
    if token is None:
        print(
            "ERROR: --token or --token-stdin is required to store a new credential.",
            file=sys.stderr,
        )
        return _shared.EXIT_USAGE_ERROR
    # Both are checked before either is written.
    if not args.zone_id:
        print("ERROR: --zone-id must not be empty.", file=sys.stderr)
        return _shared.EXIT_USAGE_ERROR
    if (
        _shared.usable_token("CLOUDFLARE_API_TOKEN", token) is None
        or _shared.usable_token("--zone-id", args.zone_id) is None
    ):
        return _shared.EXIT_USAGE_ERROR

    # Built under --dry-run too (nothing is written), so it refuses what a real run refuses.
    store = _shared.build_read_store(args, "cloudflare")
    assert store is not None  # noqa: S101 -- build_read_store always builds the store
    if isinstance(store, ProcessEnvStore):
        print(f"ERROR: {NOT_PERSISTENT_MESSAGE}", file=sys.stderr)
        return _shared.EXIT_USAGE_ERROR
    if args.dry_run:
        print(
            "[dry-run] would store CLOUDFLARE_API_TOKEN and "
            f"CLOUDFLARE_ZONE_ID={args.zone_id}"
        )
        return _shared.EXIT_OK
    store.store("CLOUDFLARE_API_TOKEN", token)
    store.store("CLOUDFLARE_ZONE_ID", args.zone_id)
    print("  CLOUDFLARE_API_TOKEN and CLOUDFLARE_ZONE_ID stored in credential store")
    return _shared.EXIT_OK


# ── verify ───────────────────────────────────────────────────────────────────

def _register_verify(verb_subparsers: _shared.SubParsersAction) -> None:
    parser = verb_subparsers.add_parser(
        "verify",
        name_line="cft token verify - verify a Cloudflare API token",
        what_when=(
            "Verifies a token against the Cloudflare API and prints its status: a "
            "user token, or with --account-id an account-owned one. Uses "
            "--token/--token-stdin if given, else the stored credential."
        ),
        examples=[
            "cft token verify",
            'printf %s "$TOKEN" | cft token verify --token-stdin',
            "cft token verify --account-id <id>",
        ],
    )
    _shared.add_account_id_arg(parser, required=False)
    _shared.add_common_credential_args(parser, purpose="CLOUDFLARE_API_TOKEN")
    parser.set_defaults(func=_cmd_verify)


def _cmd_verify(args: argparse.Namespace) -> int:
    """Resolve a token (flag/stdin or stored) and verify it against the CF API."""
    token = _shared.resolve_cli_token(args)
    if token is None:
        print(_NO_TOKEN_MESSAGE, file=sys.stderr)
        return _shared.EXIT_USAGE_ERROR

    owner = f"/accounts/{args.account_id}" if args.account_id else "/user"
    try:
        resp = api_get(token, f"{owner}/tokens/verify")
    except urllib.error.HTTPError as exc:
        print(f"  CF token verification: FAILED — HTTP {exc.code}", file=sys.stderr)
        if not args.account_id and token.startswith("cfat_"):
            print("  an account-owned (cfat_) token needs --account-id", file=sys.stderr)
        return _shared.EXIT_FAILURE

    if not resp.get("success"):
        errors: list[object] = resp.get("errors", [])
        print(f"  CF token verification: FAILED — {errors}", file=sys.stderr)
        return _shared.EXIT_FAILURE

    result: dict[str, Any] = resp.get("result") or {}
    status: str = result.get("status", "unknown")
    if status != "active":
        print(f"  CF token verification: FAILED — status={status}", file=sys.stderr)
        return _shared.EXIT_FAILURE
    if problem := not_before_problem(result.get("not_before")):
        print(f"  CF token verification: FAILED — {problem}", file=sys.stderr)
        return _shared.EXIT_FAILURE
    print(f"  CF token verification: OK (status={status})")
    return _shared.EXIT_OK


# ── audit ────────────────────────────────────────────────────────────────────

def _register_audit(verb_subparsers: _shared.SubParsersAction) -> None:
    parser = verb_subparsers.add_parser(
        "audit",
        name_line="cft token audit - audit a token's permissions against toolkit use cases",
        what_when=(
            f"Checks a token's held permission groups against the use cases "
            f"{', '.join(REQUIRED_SCOPES)} (all, or only those given with --use-case) "
            f"and reports what's missing; {NOT_CHECKED}. Other nouns are not covered. "
            "Optional: a token works without the permission to read itself. A user "
            "token, or with --account-id an account-owned one."
        ),
        examples=[
            "cft token audit --use-case dns",
            "cft token audit --json",
            "cft token audit --account-id <id>",
        ],
    )
    _shared.add_account_id_arg(parser, required=False)
    parser.add_argument(
        "--use-case",
        action="append",
        choices=list(REQUIRED_SCOPES),
        help="Judge only this use case (repeatable; default: all).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit NDJSON instead of a table (default: off).",
    )
    _shared.add_common_credential_args(parser, purpose="CLOUDFLARE_API_TOKEN")
    parser.set_defaults(func=_cmd_audit)


def _audit_verify_token(token: str, owner: str) -> tuple[str, str, str | None]:
    """Return (token_id, status, why it cannot be audited or None) from the verify endpoint."""
    data = api_get(token, f"{owner}/tokens/verify")
    result: dict[str, Any] = data.get("result") or {}
    token_id = str(result.get("id") or "")
    status = str(result.get("status", "unknown"))
    if not data.get("success"):
        problem = f"the token cannot be used: verify was refused: {data.get('errors')}"
    elif status != "active":
        problem = f"the token cannot be used: status={status}"
    elif early := not_before_problem(result.get("not_before")):
        problem = f"the token cannot be used: {early}"
    elif not token_id:
        problem = "the verify answer has no token id, so the token's policies cannot be read"
    else:
        problem = None
    return token_id, status, problem


def _fetch_permissions(token: str, owner: str, token_id: str) -> Permissions:
    """Read the token's own policies."""
    return read_permissions(api_get(token, f"{owner}/tokens/{token_id}"))


def _build_results(permissions: Permissions, use_cases: list[str]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for use_case in use_cases:
        accepted = [accepted_names(n) for n in REQUIRED_SCOPES[use_case]]
        missing = [a[0] for a in accepted if permissions.held.isdisjoint(a)]
        rows.append({
            "use_case": use_case,
            "required": [a[0] for a in accepted],
            "missing": missing,
            "denied": sorted(permissions.denied & {n for a in accepted for n in a}),
            "ok": len(missing) == 0,
            "note": NOT_CHECKED,
        })
    return rows


def _emit_json(rows: list[dict[str, Any]]) -> None:
    for row in rows:
        print(json.dumps(row))


def _emit_table(
    rows: list[dict[str, Any]],
    token_id: str,
    status: str,
    permissions: Permissions,
) -> None:
    header = f"CF Token Audit — status: {status}  (id: {token_id})"
    rule = "─" * max(len(header), 55)
    print(header)
    print(rule)
    col_w = 14
    req_w = 40
    print(f"{'Use case':<{col_w}}{'Required scopes':<{req_w}}Status")
    for row in rows:
        required_str = ", ".join(row["required"])
        if row["ok"]:
            status_str = "✓ OK"
        elif permissions.unknown:
            status_str = "✗ CANNOT TELL"
        else:
            status_str = f"✗ MISSING: {', '.join(row['missing'])}"
        print(f"{row['use_case']:<{col_w}}{required_str:<{req_w}}{status_str}")
    print(rule)
    # Every name that would satisfy a row, in first-seen order for deterministic output.
    accepted = dict.fromkeys(
        name
        for row in rows
        for required in row["required"]
        for name in accepted_names(required)
    )
    held_display = ", ".join(n for n in accepted if n in permissions.held)
    print(f"Held permissions: {held_display}")
    if permissions.denied:
        print(f"Denied by policy: {', '.join(sorted(permissions.denied))}")
    print(f"Note: {NOT_CHECKED}.")


def _cmd_audit(args: argparse.Namespace) -> int:
    """Resolve a token, verify it, fetch its held permissions, and report scope gaps."""
    token = _shared.resolve_cli_token(args)
    if token is None:
        print(_NO_TOKEN_MESSAGE, file=sys.stderr)
        return _shared.EXIT_USAGE_ERROR

    owner = f"/accounts/{args.account_id}" if args.account_id else "/user"
    try:
        token_id, status, problem = _audit_verify_token(token, owner)
        if problem:
            print(f"ERROR: {problem}", file=sys.stderr)
            return _shared.EXIT_FAILURE
        try:
            permissions = _fetch_permissions(token, owner, token_id)
        except urllib.error.HTTPError as exc:
            if exc.code != 403:
                raise
            name = token_read_name(account=bool(args.account_id))
            print(
                "ERROR: the token is valid but may not read its own policies (403), so it "
                "cannot be audited. Auditing is optional: do not widen a working token for "
                f"it. (The read needs '{name}'.)",
                file=sys.stderr,
            )
            return _shared.EXIT_USAGE_ERROR
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            print(
                "ERROR: token verification failed (401/403 — check token validity).",
                file=sys.stderr,
            )
            if not args.account_id and token.startswith("cfat_"):
                print("  an account-owned (cfat_) token needs --account-id", file=sys.stderr)
        else:
            print(f"ERROR: Cloudflare API returned HTTP {exc.code}.", file=sys.stderr)
        return _shared.EXIT_USAGE_ERROR
    except urllib.error.URLError as exc:
        print(f"ERROR: network error contacting Cloudflare API: {exc}", file=sys.stderr)
        return _shared.EXIT_USAGE_ERROR

    use_cases = list(dict.fromkeys(args.use_case or REQUIRED_SCOPES))
    rows = _build_results(permissions, use_cases)
    if permissions.unknown:
        print(
            f"ERROR: cannot tell what the token may do: {permissions.unknown}",
            file=sys.stderr,
        )

    if args.json:
        _emit_json(rows)
    else:
        _emit_table(rows, token_id, status, permissions)

    return _shared.EXIT_OK if all(r["ok"] for r in rows) else _shared.EXIT_FAILURE


# ── preflight ────────────────────────────────────────────────────────────────

#: Token and id variables the process-env backend reads.
_TOKEN_ENV_KEYS = tuple(
    dict.fromkeys(("CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ZONE_ID", *DEFAULT_TOKEN_KEYS))
)


def _register_preflight(verb_subparsers: _shared.SubParsersAction) -> None:
    parser = verb_subparsers.add_parser(
        "preflight",
        name_line="cft token preflight - which credential backends and variables work",
        what_when=(
            "Reports which credential backends are usable on this host and which "
            "environment variables are set or bad. Nothing is contacted or written, "
            "and no secret is printed. Exits 1 if a variable or --env-path holds a bad value."
        ),
        examples=["cft token preflight", "cft token preflight --env-path .env"],
    )
    parser.add_argument(
        "--env-path",
        type=Path,
        default=None,
        metavar="PATH",
        help=(
            "Also check this .env file (default: none). On Windows, commands given it read only "
            "this file; --store keyring uses Windows Credential Manager."
        ),
    )
    parser.set_defaults(func=_cmd_preflight)


def _env_file_token_problems(env_path: Path) -> list[str]:
    """What is wrong with the token and id values stored in *env_path*."""
    store = EnvStore(env_path)
    found: list[str] = []
    for key in _TOKEN_ENV_KEYS:
        try:
            value = store.retrieve(key)
        except (OSError, UnicodeDecodeError):
            return ["--env-path cannot be read as UTF-8 text"]
        if value and (problem := value_problem(f"{key} in --env-path", value)):
            found.append(problem)
    return found


def _cmd_preflight(args: argparse.Namespace) -> int:
    """Print the backend report, the variables, and every bad value."""
    report = backend_report(args.env_path)
    print("Backends (nothing is contacted)")
    for name, ok, detail in report:
        print(f"  {name:<12} {'usable' if ok else 'unusable':<9} {detail}")
    if args.env_path is not None:
        auto = "env"
    else:
        auto = "keyring" if platform.system() == "Windows" else "process-env"
    print(f"--store auto uses: {auto}")

    bad: list[str] = []
    print("Environment variables (values are not shown)")
    for key in _TOKEN_ENV_KEYS:
        value = os.environ.get(key)
        if value and (problem := value_problem(key, value)):
            bad.append(problem)
        print(f"  {key:<30} {'set' if value else 'not set'}")

    if args.env_path is not None and args.env_path.is_file():
        bad += _env_file_token_problems(args.env_path)

    for problem in bad:
        print(f"BAD: {problem}")
    return _shared.EXIT_FAILURE if bad else _shared.EXIT_OK
