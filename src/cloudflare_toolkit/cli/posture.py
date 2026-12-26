"""cli/posture.py — `cft posture` noun: `report` verb.

A multi-zone SSL/TLS/HTTPS-only/WAF/HSTS check table with a score per zone, as a table or JSON.
"""
from __future__ import annotations

import argparse
import http.client
import json
import sys
import urllib.error
from typing import Any, cast

from cloudflare_toolkit._http import api_get, resolve_zone_id
from cloudflare_toolkit.cli import _shared
from cloudflare_toolkit.hsts import (
    _HSTS_TARGET,  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
)

_DIVIDER = "─" * 38

CheckResult = dict[str, Any]

#: Everything an unanswered or unreadable request raises (`OSError` covers `URLError`).
_UNREADABLE = (OSError, ValueError, KeyError, TypeError, http.client.HTTPException)


def _check_ssl(token: str, zone_id: str) -> CheckResult:
    try:
        data: dict[str, Any] = api_get(token, f"/zones/{zone_id}/settings/ssl")
        value: str = str(data["result"]["value"])
    except _UNREADABLE:
        return {"value": "error", "status": "error"}
    if value == "strict":
        return {"value": value, "status": "ok"}
    if value == "full":
        return {"value": value, "status": "warn", "expected": "strict"}
    return {"value": value, "status": "fail", "expected": "strict"}


def _check_min_tls(token: str, zone_id: str) -> CheckResult:
    try:
        data: dict[str, Any] = api_get(token, f"/zones/{zone_id}/settings/min_tls_version")
        value: str = str(data["result"]["value"])
    except _UNREADABLE:
        return {"value": "error", "status": "error"}
    if value in ("1.2", "1.3"):
        return {"value": value, "status": "ok", "expected": "1.2+"}
    return {"value": value, "status": "fail", "expected": "1.2+"}


def _check_always_https(token: str, zone_id: str) -> CheckResult:
    try:
        data: dict[str, Any] = api_get(token, f"/zones/{zone_id}/settings/always_use_https")
        value: str = str(data["result"]["value"])
    except _UNREADABLE:
        return {"value": "error", "status": "error"}
    if value == "on":
        return {"value": value, "status": "ok"}
    return {"value": value, "status": "fail"}


def _check_waf(token: str, zone_id: str) -> CheckResult:
    try:
        data: dict[str, Any] = api_get(token, f"/zones/{zone_id}/settings/waf")
        value: str = str(data["result"]["value"])
    except _UNREADABLE:
        return {"value": "error", "status": "error"}
    if value == "on":
        return {"value": value, "status": "ok"}
    return {"value": value, "status": "fail"}


def _check_hsts(token: str, zone_id: str) -> CheckResult:
    try:
        data: dict[str, Any] = api_get(token, f"/zones/{zone_id}/settings/security_header")
        result: dict[str, Any] = data.get("result") or {}
        value: dict[str, Any] = result.get("value") or {}
        sts: Any = value["strict_transport_security"]
    except _UNREADABLE:
        return {"configured": False, "status": "error"}
    if not isinstance(sts, dict):
        return {"configured": False, "status": "error"}
    sts = cast(dict[str, Any], sts)
    configured = all(sts.get(k) == v for k, v in _HSTS_TARGET.items())
    if configured:
        return {"configured": True, "status": "ok"}
    return {"configured": False, "status": "fail"}


_CHECKS: list[tuple[str, str, Any]] = [
    ("ssl", "SSL mode", _check_ssl),
    ("min_tls_version", "Min TLS", _check_min_tls),
    ("always_use_https", "HTTPS-only", _check_always_https),
    ("waf", "WAF", _check_waf),
    ("hsts", "HSTS", _check_hsts),
]


def _status_symbol(status: str) -> str:
    if status == "ok":
        return "✓ OK"
    if status == "warn":
        return "⚠ WARN"
    if status == "fail":
        return "✗ FAIL"
    return "! ERR"


def _display_value(key: str, result: CheckResult) -> str:
    if result.get("status") == "error":
        return "error"
    if key == "hsts":
        return "configured" if result.get("configured") else "not configured"
    return str(result.get("value", ""))


def _print_zone_table(fqdn: str, zone_id: str, checks: dict[str, CheckResult]) -> None:
    print(f"\nZone: {fqdn} (zone_id: {zone_id})")
    print(_DIVIDER)
    print(f"{'Check':<16} {'Value':<14} {'Status'}")
    for key, label, _ in _CHECKS:
        result = checks[key]
        status = str(result.get("status", "error"))
        sym = _status_symbol(status)
        val = _display_value(key, result)
        expected = result.get("expected")
        suffix = f" (expected: {expected})" if expected and status in ("warn", "fail") else ""
        print(f"{label:<16} {val:<14} {sym}{suffix}")
    print(_DIVIDER)
    score = sum(1 for r in checks.values() if r.get("status") == "ok")
    print(f"Score: {score}/{len(_CHECKS)}")


def _print_zone_json(fqdn: str, zone_id: str, checks: dict[str, CheckResult]) -> None:
    score = sum(1 for r in checks.values() if r.get("status") == "ok")
    obj: dict[str, Any] = {
        "zone": fqdn,
        "zone_id": zone_id,
        "checks": checks,
        "score": score,
        "total": len(_CHECKS),
    }
    print(json.dumps(obj))


def _run_zone(token: str, fqdn: str) -> tuple[dict[str, CheckResult], str | None]:
    try:
        zone_id = resolve_zone_id(token, fqdn)
    except json.JSONDecodeError:  # a `ValueError`, but not "no such zone"
        raise
    except ValueError:
        return {}, None
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise RuntimeError(
                f"API authentication error ({exc.code}) resolving {fqdn!r} — "
                "check your token permissions."
            ) from exc
        raise

    checks: dict[str, CheckResult] = {}
    for key, _label, fn in _CHECKS:
        checks[key] = fn(token, zone_id)

    return checks, zone_id


def register(subparsers: _shared.SubParsersAction) -> None:
    """Register the `posture` noun and its verbs on the top-level subparsers."""
    parser = subparsers.add_parser(
        "posture",
        name_line="cft posture - Cloudflare zone security posture checks",
        what_when=(
            "Checks SSL/TLS/HTTPS-only/WAF/HSTS security posture across one or "
            "more zones. Reach for this noun to audit a zone's security "
            "configuration in one command."
        ),
        examples=["cft posture report --fqdn example.com"],
    )
    verb_subparsers = parser.add_subparsers(dest="verb", required=True)
    _register_report(verb_subparsers)


def _register_report(verb_subparsers: _shared.SubParsersAction) -> None:
    parser = verb_subparsers.add_parser(
        "report",
        name_line="cft posture report - check the security posture of one or more zones",
        what_when=(
            "Checks SSL mode, minimum TLS version, HTTPS-only redirect, WAF, "
            "and HSTS configuration for one or more zones and prints a "
            "per-zone score. Read-only — makes no changes. Exit 1 for a failed "
            "check or a zone not found; 2 when a lookup or check could not be read."
        ),
        examples=[
            "cft posture report --fqdn example.com",
            "cft posture report --fqdn a.com --fqdn b.com --json",
        ],
    )
    parser.add_argument(
        "--fqdn",
        nargs="+",
        action="extend",
        required=True,
        metavar="FQDN",
        help="One or more domains to check; repeatable (required, no default).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print one JSON object per zone instead of a table (default: off).",
    )
    _shared.add_common_credential_args(parser, purpose="CLOUDFLARE_API_TOKEN")
    parser.set_defaults(func=_cmd_report)


def _cmd_report(args: argparse.Namespace) -> int:
    """Resolve a token, check every `--fqdn` zone's posture, and print results."""
    token = _shared.resolve_cli_token(args)
    if token is None:
        print(
            "ERROR: no token available — provide --token/--token-stdin or "
            "store credentials first.",
            file=sys.stderr,
        )
        return _shared.EXIT_USAGE_ERROR

    any_fail = False
    unjudged = False

    for fqdn in args.fqdn:
        try:
            checks, zone_id = _run_zone(token, fqdn)
        except RuntimeError as exc:  # the token was refused (401/403), or `success: false`
            print(f"ERROR: {exc}", file=sys.stderr)
            return _shared.EXIT_USAGE_ERROR
        except _UNREADABLE as exc:
            print(f"ERROR: could not look up {fqdn!r}: {exc} — not checked.", file=sys.stderr)
            unjudged = True
            continue

        if zone_id is None:
            print(f"ERROR: No Cloudflare zone found for {fqdn!r} — not checked.", file=sys.stderr)
            any_fail = True
            continue

        if args.json:
            _print_zone_json(fqdn, zone_id, checks)
        else:
            _print_zone_table(fqdn, zone_id, checks)

        if any(r.get("status") == "fail" for r in checks.values()):
            any_fail = True
        if any(r.get("status") == "error" for r in checks.values()):
            unjudged = True

    if unjudged:  # wins over a failed check: the report is incomplete
        return _shared.EXIT_USAGE_ERROR
    return _shared.EXIT_FAILURE if any_fail else _shared.EXIT_OK
