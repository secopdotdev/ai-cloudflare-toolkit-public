"""cli/certmanager.py — `cft certmanager` noun: `preflight` verb.

Ordered pre-flight checks with PASS/WARN/FAIL results and a 0/1/2 exit-code contract (see
`_exit_code`; 2 is also the code for a missing token).
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
from dataclasses import dataclass, field
from typing import Any, Literal

from cloudflare_toolkit._http import (
    api_delete,
    api_get,
    api_post,
    zone_candidates,
    zones_named,
)
from cloudflare_toolkit.cli import _shared
from cloudflare_toolkit.token_policy import (
    NOT_CHECKED,
    accepted_names,
    not_before_problem,
    read_permissions,
    token_read_name,
)

Status = Literal["PASS", "WARN", "FAIL", "SKIP"]

_STATUS_ICON: dict[str, str] = {
    "PASS": "✓ PASS",
    "WARN": "⚠ WARN",
    "FAIL": "✗ FAIL",
    "SKIP": "– SKIP",
}


@dataclass
class CheckResult:
    name: str
    status: Status
    detail: str = field(default="")
    #: Permission groups this check needs that a `deny` policy removed.
    denied: list[str] = field(default_factory=list[str])


def _tokens_path(account_id: str | None) -> str:
    """Account-owned tokens are read under their account, user tokens under `/user`."""
    return f"/accounts/{account_id}/tokens" if account_id else "/user/tokens"


def check_token_valid(token: str, account_id: str | None = None) -> tuple[CheckResult, str | None]:
    """CHECK 1 — Token valid. Returns (result, token_id)."""
    try:
        data = api_get(token, f"{_tokens_path(account_id)}/verify")
    except urllib.error.HTTPError:
        return CheckResult("Token valid", "FAIL", "token rejected by Cloudflare API"), None

    result: dict[str, Any] = data.get("result") or {}
    if data.get("success") and result.get("status") == "active":
        if problem := not_before_problem(result.get("not_before")):
            return CheckResult("Token valid", "FAIL", problem), None
        token_id: str | None = result.get("id")
        return CheckResult("Token valid", "PASS", "status=active"), token_id
    status_val: str = str(result.get("status", "unknown"))
    return CheckResult("Token valid", "FAIL", f"status={status_val}"), None


def check_zone_exists(token: str, fqdn: str) -> tuple[CheckResult, str | None, bool | None]:
    """CHECK 2 — Zone exists and is active. Returns (result, zone_id, paused)."""
    zones: list[dict[str, Any]] = []
    for name in zone_candidates(fqdn):
        try:
            data = api_get(token, f"/zones?name={name}&status=active")
        except urllib.error.HTTPError as exc:
            return (
                CheckResult("Zone exists", "FAIL", f"API error: HTTP {exc.code}"),
                None,
                None,
            )
        if data.get("success") is False:  # not "no such zone": the parent must not answer for it
            detail = f"API error: lookup of {name} failed: {data.get('errors')}"
            return CheckResult("Zone exists", "FAIL", detail), None, None
        zones = zones_named(data.get("result") or [], name)
        if zones:
            break
    if not zones:
        return CheckResult("Zone exists", "FAIL", f"no active zone found for {fqdn}"), None, None

    zone = zones[0]
    zone_id: str = zone["id"]
    paused: bool = bool(zone.get("paused", False))
    return CheckResult("Zone exists", "PASS", f"zone_id={zone_id}"), zone_id, paused


def check_zone_not_paused(paused: bool) -> CheckResult:
    """CHECK 3 — Zone not paused."""
    if paused:
        return CheckResult(
            "Zone not paused",
            "WARN",
            "paused=true — cert-manager challenges will fail",
        )
    return CheckResult("Zone not paused", "PASS")


def check_token_dns_write(
    token: str, token_id: str, account_id: str | None = None
) -> CheckResult:
    """CHECK 4 — Token has DNS Write scope."""
    try:
        data = api_get(token, f"{_tokens_path(account_id)}/{token_id}")
    except urllib.error.HTTPError as exc:
        if exc.code == 403:
            reader = token_read_name(account=bool(account_id))
            return CheckResult(
                "Token has DNS Write",
                "WARN",
                f"Cannot verify scopes — token lacks {reader};"
                " check manually in CF dashboard",
            )
        return CheckResult("Token has DNS Write", "FAIL", f"API error: HTTP {exc.code}")

    permissions = read_permissions(data)
    if permissions.unknown:
        return CheckResult("Token has DNS Write", "FAIL", f"cannot tell: {permissions.unknown}")
    accepted = accepted_names("DNS Write")
    for name in accepted:
        if name in permissions.held:
            return CheckResult("Token has DNS Write", "PASS", f"permission: {name}")
    if denied := sorted(permissions.denied.intersection(accepted)):
        detail = f"removed by a deny policy: {', '.join(denied)}"
        return CheckResult("Token has DNS Write", "FAIL", detail, denied)
    return CheckResult("Token has DNS Write", "FAIL", "no DNS Write permission found")


def check_record_ttl(token: str, zone_id: str, fqdn: str) -> CheckResult:
    """CHECK 5 — Zone record TTL acceptable."""
    try:
        data = api_get(token, f"/zones/{zone_id}/dns_records?type=A&name={fqdn}")
    except urllib.error.HTTPError as exc:
        return CheckResult(
            "Record TTL acceptable", "WARN", f"could not query A records: HTTP {exc.code}"
        )

    records: list[dict[str, Any]] = data.get("result") or []
    if not records:
        return CheckResult("Record TTL acceptable", "PASS", "no A record")

    ttl: int = int(records[0].get("ttl", 0))
    if ttl <= 300:
        return CheckResult("Record TTL acceptable", "PASS", f"A record TTL={ttl}")
    return CheckResult(
        "Record TTL acceptable", "WARN", f"A record TTL={ttl} — propagation will be slow"
    )


def check_write_probe(token: str, zone_id: str, fqdn: str) -> CheckResult:
    """CHECK 6 (--write-probe) — Write access verified."""
    record_name = f"_acme-challenge-preflight.{fqdn}"
    try:
        resp = api_post(
            token,
            f"/zones/{zone_id}/dns_records",
            {"type": "TXT", "name": record_name, "content": "preflight-test", "ttl": 60},
        )
    except urllib.error.HTTPError as exc:
        return CheckResult("Write access verified", "FAIL", f"create failed: HTTP {exc.code}")

    if not resp.get("success"):
        errors: list[Any] = resp.get("errors") or []
        return CheckResult(
            "Write access verified", "FAIL", f"create returned non-success: {errors}"
        )

    result_body: dict[str, Any] = resp.get("result") or {}
    record_id: str | None = result_body.get("id")
    if not record_id:
        return CheckResult(
            "Write access verified",
            "WARN",
            f"create of {record_name} returned no record id, so nothing was deleted"
            " — remove manually",
        )
    try:
        deleted = api_delete(token, f"/zones/{zone_id}/dns_records/{record_id}")
        failure = None if deleted.get("success") else str(deleted.get("errors"))
    except (OSError, ValueError) as exc:  # OSError covers HTTPError
        failure = str(exc)
    if failure is not None:
        return CheckResult(
            "Write access verified",
            "WARN",
            f"created {record_name} but delete failed ({failure}) — remove manually",
        )

    return CheckResult("Write access verified", "PASS", f"created and deleted {record_name}")


def _render_table(fqdn: str, results: list[CheckResult]) -> None:
    width = 42
    print(f"\ncert-manager DNS-01 Pre-flight — {fqdn}")
    print("─" * width)
    print(f"{'Check':<24} {'Status':<8} Detail")
    for r in results:
        icon = _STATUS_ICON[r.status]
        detail = f"  {r.detail}" if r.detail else ""
        print(f"{r.name:<24} {icon:<8}{detail}")
    print("─" * width)

    pass_count = sum(1 for r in results if r.status == "PASS")
    warn_count = sum(1 for r in results if r.status == "WARN")
    fail_count = sum(1 for r in results if r.status == "FAIL")
    overall = "FAIL" if fail_count else ("WARN" if warn_count else "PASS")
    print(f"Overall: {overall} ({pass_count} PASS, {warn_count} WARN, {fail_count} FAIL)")
    print(f"Note: {NOT_CHECKED}.\n")


def _render_json(fqdn: str, results: list[CheckResult]) -> None:
    fail_count = sum(1 for r in results if r.status == "FAIL")
    warn_count = sum(1 for r in results if r.status == "WARN")
    overall = "FAIL" if fail_count else ("WARN" if warn_count else "PASS")
    out: dict[str, Any] = {
        "fqdn": fqdn,
        "overall": overall,
        "note": NOT_CHECKED,
        "checks": [
            {"name": r.name, "status": r.status, "detail": r.detail, "denied": r.denied}
            for r in results
        ],
    }
    print(json.dumps(out, indent=2))


def _exit_code(results: list[CheckResult]) -> int:
    """1 for a failed check; 2 when DNS Write was not proven or challenges will fail; else 0.

    A write probe that created its record proves DNS Write, whatever the scope check could read.
    Other warnings (record TTL, a probe record left behind) do not change the exit code.
    """
    if any(r.status == "FAIL" for r in results):
        return _shared.EXIT_FAILURE
    status = {r.name: r.status for r in results}
    proven = status.get("Token has DNS Write") == "PASS" or status.get(
        "Write access verified"
    ) in ("PASS", "WARN")
    if not proven or status.get("Zone not paused") != "PASS":
        return _shared.EXIT_USAGE_ERROR
    return _shared.EXIT_OK


def register(subparsers: _shared.SubParsersAction) -> None:
    """Register the `certmanager` noun and its verbs on the top-level subparsers."""
    parser = subparsers.add_parser(
        "certmanager",
        name_line="cft certmanager - cert-manager DNS-01 pre-flight checks",
        what_when=(
            "Verifies a Cloudflare API token is ready for cert-manager's "
            "DNS-01 challenge flow before wiring it into a cluster. Reach "
            "for this noun before deploying a new cert-manager Issuer."
        ),
        examples=["cft certmanager preflight --fqdn example.com"],
    )
    verb_subparsers = parser.add_subparsers(dest="verb", required=True)
    _register_preflight(verb_subparsers)


def _register_preflight(verb_subparsers: _shared.SubParsersAction) -> None:
    parser = verb_subparsers.add_parser(
        "preflight",
        name_line="cft certmanager preflight - pre-flight a token for cert-manager DNS-01",
        what_when=(
            "Runs ordered checks (token valid, zone exists, zone not paused, "
            "DNS Write scope, record TTL, optional write-probe) to confirm "
            "a token is ready for cert-manager's DNS-01 challenge flow "
            "before wiring it into a cluster. Exit 0 ready; 1 a check failed; "
            "2 the zone is paused, or DNS Write was not proven (--write-probe "
            "can prove it)."
        ),
        examples=[
            "cft certmanager preflight --fqdn example.com",
            "cft certmanager preflight --fqdn example.com --write-probe",
        ],
    )
    _shared.add_account_id_arg(parser, required=False)
    parser.add_argument(
        "--fqdn",
        required=True,
        metavar="FQDN",
        help="Domain cert-manager will challenge (required, no default).",
    )
    parser.add_argument(
        "--write-probe",
        action="store_true",
        help=(
            "Create and delete a TXT record to verify write access "
            "(default: off — creates and deletes a TXT record to verify write access)."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit results as JSON (default: off).",
    )
    _shared.add_common_credential_args(parser, purpose="CLOUDFLARE_API_TOKEN")
    parser.set_defaults(func=_cmd_preflight)


def _cmd_preflight(args: argparse.Namespace) -> int:
    """Resolve a token and run the ordered cert-manager DNS-01 pre-flight checks."""
    token = _shared.resolve_cli_token(args)
    if token is None:
        print(
            "ERROR: no token available — provide --token/--token-stdin or "
            "store credentials first.",
            file=sys.stderr,
        )
        return _shared.EXIT_USAGE_ERROR

    fqdn: str = args.fqdn
    results: list[CheckResult] = []

    r1, token_id = check_token_valid(token, args.account_id)
    results.append(r1)
    if r1.status == "FAIL":
        if args.json:
            _render_json(fqdn, results)
        else:
            _render_table(fqdn, results)
        return _shared.EXIT_FAILURE

    r2, zone_id, paused = check_zone_exists(token, fqdn)
    results.append(r2)
    if r2.status == "FAIL" or zone_id is None:
        if args.json:
            _render_json(fqdn, results)
        else:
            _render_table(fqdn, results)
        return _shared.EXIT_FAILURE

    results.append(check_zone_not_paused(bool(paused)))

    if token_id:
        results.append(check_token_dns_write(token, token_id, args.account_id))
    else:
        detail = "cannot check: the verify answer has no token id"
        results.append(CheckResult("Token has DNS Write", "WARN", detail))

    results.append(check_record_ttl(token, zone_id, fqdn))

    if args.write_probe and args.dry_run:
        results.append(
            CheckResult(
                "Write access verified",
                "SKIP",
                f"[dry-run] would create and delete TXT _acme-challenge-preflight.{fqdn}",
            )
        )
    elif args.write_probe:
        results.append(check_write_probe(token, zone_id, fqdn))

    if args.json:
        _render_json(fqdn, results)
    else:
        _render_table(fqdn, results)

    return _exit_code(results)
