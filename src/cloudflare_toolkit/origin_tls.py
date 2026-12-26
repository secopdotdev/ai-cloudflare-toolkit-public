"""Cloudflare Authenticated Origin Pulls (AOP) provisioning: zone-level and per-hostname.

Uploads an origin-pull client certificate to a zone and enables AOP so Cloudflare's edge
presents OUR client cert to the origin, which is configured to require and verify it.
Defeats the orange-cloud bypass: only our zone's edge holds the cert.

API contract (api.cloudflare.com/client/v4):
  GET  /zones/{zone_id}/origin_tls_client_auth            -> list certs
  POST /zones/{zone_id}/origin_tls_client_auth            -> upload {certificate, private_key}
  PUT  /zones/{zone_id}/origin_tls_client_auth/settings   -> {enabled: bool}
  .../origin_tls_client_auth/hostnames[/certificates]     -> per-hostname certs/associations

Token permission: Zone -> SSL and Certificates -> Edit.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import urllib.error
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

from ._http import api_delete, api_get, api_post, api_put, resolve_zone, resolve_zone_id
from .cred_store import EnvStore

EXIT_PENDING = 3  # no approved plan: nothing written
DEFAULT_APPROVAL_KEY = "CLOUDFLARE_AOP_APPROVED_PLAN"
#: Operator override: enabled only for ONE occurrence of exactly `true` (case-insensitive).
#: Default off.
#: When on, foreign origin-pull certificates no longer block --apply (the plan records a
#: ZONE-WIDE IMPACT line and the flag is bound into the approval digest). Read strictly from the
#: process environment and the --env-path file (see parse_foreign_override); disagreement = off.
ALLOW_FOREIGN_ENV_KEY = "CLOUDFLARE_AOP_ALLOW_FOREIGN_CERTS"
#: Token key fall-through used by `cft tls`: a dedicated SSL:Edit token (two accepted names),
#: then the general token.
DEFAULT_TOKEN_KEYS = [
    "CLOUDFLARE_ORIGIN_TLS_RW_TOKEN",
    "CF_ORIGIN_TLS_RW_TOKEN",
    "CLOUDFLARE_API_TOKEN",
]


def _check(resp: dict[str, Any], what: str) -> dict[str, Any]:
    if not resp.get("success", False):
        errs = "; ".join(e.get("message", "?") for e in resp.get("errors", [])) or "unknown error"
        raise RuntimeError(f"Cloudflare AOP {what} failed: {errs}")
    return resp


#: A certificate in one of these states is already going: not reused, and not deleted again.
_BEING_DELETED = frozenset({"pending_deletion", "deleted"})
#: The error code for a certificate Cloudflare refuses to delete because a hostname may still be
#: bound to it. Unverified against Cloudflare's docs.
_DELETE_REFUSED = 1433


class DeleteRefused(RuntimeError):
    """Cloudflare refused to delete the certificate; it is still there."""


def _refused(reply: object) -> bool:
    if not isinstance(reply, dict):
        return False
    errors = cast(list[object], cast(dict[str, Any], reply).get("errors") or [])
    return bool(errors) and all(
        isinstance(e, dict) and cast(dict[str, Any], e).get("code") == _DELETE_REFUSED
        for e in errors
    )


def _delete_cert(token: str, path: str, what: str) -> None:
    """DELETE a certificate. Raises `DeleteRefused` for error 1433, in an HTTP error or a reply."""
    try:
        resp = api_delete(token, path)
    except urllib.error.HTTPError as exc:
        try:
            resp = json.loads(exc.read())
        except (OSError, ValueError):
            raise exc from None
        if exc.code != 400 or not _refused(resp):
            raise
    if _refused(resp):
        raise DeleteRefused(f"Cloudflare refused to delete it (error {_DELETE_REFUSED})")
    _check(resp, what)


def _delete_unless_refused(
    delete: Callable[[str, str, str], None], token: str, zone_id: str, cert_id: str
) -> bool:
    """True when deleted; False, with a note, when Cloudflare refuses."""
    try:
        delete(token, zone_id, cert_id)
    except DeleteRefused as exc:
        _err(f"NOTE: kept certificate {cert_id}: {exc}.")
        return False
    return True


def _norm_pem(pem: str) -> str:
    """Whitespace-normalized PEM body for identity comparison (stdlib-only)."""
    return "".join(pem.split())


def _cert_rows(resp: dict[str, Any], what: str) -> list[dict[str, Any]]:
    """The certificates of a listing; refused if it has pages this reader would not see."""
    info = cast(dict[str, Any], _check(resp, what).get("result_info") or {})
    pages: object = info.get("total_pages")
    if isinstance(pages, int) and pages > 1:
        raise RuntimeError(
            f"Cloudflare AOP {what}: the list has {pages} pages and only the first is read"
        )
    return cast(list[dict[str, Any]], resp.get("result") or [])


def list_client_certs(token: str, zone_id: str) -> list[dict[str, Any]]:
    return _cert_rows(api_get(token, f"/zones/{zone_id}/origin_tls_client_auth"), "list")


def upload_client_cert(token: str, zone_id: str, cert_pem: str, key_pem: str) -> str:
    resp = _check(
        api_post(
            token,
            f"/zones/{zone_id}/origin_tls_client_auth",
            {"certificate": cert_pem, "private_key": key_pem},
        ),
        "upload",
    )
    return resp["result"]["id"]


def delete_client_cert(token: str, zone_id: str, cert_id: str) -> None:
    _delete_cert(token, f"/zones/{zone_id}/origin_tls_client_auth/{cert_id}", "delete")


def set_aop_enabled(token: str, zone_id: str, enabled: bool) -> bool:
    resp = _check(
        api_put(token, f"/zones/{zone_id}/origin_tls_client_auth/settings", {"enabled": enabled}),
        "settings",
    )
    result: dict[str, Any] = resp.get("result") or {}
    confirmed: object = result.get("enabled")
    if not isinstance(confirmed, bool):
        raise RuntimeError("AOP settings reply has no `enabled` value; the setting is unconfirmed")
    return confirmed


def get_aop_enabled(token: str, zone_id: str) -> bool:
    resp = _check(
        api_get(token, f"/zones/{zone_id}/origin_tls_client_auth/settings"), "settings read"
    )
    result: dict[str, Any] = resp.get("result") or {}
    if "enabled" not in result:
        raise RuntimeError("AOP settings reply has no `enabled` value; the setting is unknown")
    return bool(result["enabled"])


_HOSTNAMES = "origin_tls_client_auth/hostnames"
_MAX_ASSOCIATIONS = 100  # Cloudflare: 100 maximum associations per PUT/certificate


def list_hostname_certs(token: str, zone_id: str) -> list[dict[str, Any]]:
    path = f"/zones/{zone_id}/{_HOSTNAMES}/certificates"
    return _cert_rows(api_get(token, path), "hostname cert list")


def upload_hostname_cert(token: str, zone_id: str, cert_pem: str, key_pem: str) -> str:
    """Upload a per-hostname client cert. Body is exactly {certificate, private_key}."""
    resp = _check(
        api_post(
            token,
            f"/zones/{zone_id}/{_HOSTNAMES}/certificates",
            {"certificate": cert_pem, "private_key": key_pem},
        ),
        "hostname cert upload",
    )
    return resp["result"]["id"]


def get_hostname_config(
    token: str, zone_id: str, hostnames: list[str]
) -> dict[str, dict[str, Any]]:
    """Current per-hostname association for each hostname (one GET per host)."""
    out: dict[str, dict[str, Any]] = {}
    for host in hostnames:
        resp = _check(
            api_get(token, f"/zones/{zone_id}/{_HOSTNAMES}/{host}"), f"hostname read ({host})"
        )
        out[host] = cast(dict[str, Any], resp.get("result") or {})
    return out


def delete_hostname_cert(token: str, zone_id: str, cert_id: str) -> None:
    """Delete a per-hostname client cert (callers must first re-point its associations)."""
    _delete_cert(
        token, f"/zones/{zone_id}/{_HOSTNAMES}/certificates/{cert_id}", "hostname cert delete"
    )


def set_hostname_associations(
    token: str,
    zone_id: str,
    cert_id: str,
    hostnames: list[str],
    *,
    enabled: bool | None,
    existing: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Associate (True), disable (False) or void the association (None) of cert_id with hostnames.

    Whether the PUT replaces the whole config is unverified, so this MERGES: every
    `existing` entry for a hostname NOT in `hostnames` is re-sent untouched
    (hostname/cert_id/enabled), followed by ours. Sent in chunks of 100.
    NOTE: apply_plan's associate PUT passes only the associations of ITS OWN hostnames (its void
    PUT passes the scanned ones too), and no caller knows of a host it did not read; the
    protection for such hosts is that apply REFUSES while a foreign hostname cert exists
    (FOREIGN_REFUSAL), not this merge.
    """
    if not hostnames:
        raise ValueError("hostnames must not be empty")
    ours = set(hostnames)
    entries: list[dict[str, Any]] = [
        {"hostname": e.get("hostname", h), "cert_id": e.get("cert_id"), "enabled": e.get("enabled")}
        for h, e in existing.items()
        if h not in ours
    ]
    entries += [{"hostname": h, "cert_id": cert_id, "enabled": enabled} for h in hostnames]
    result: list[dict[str, Any]] = []
    for i in range(0, len(entries), _MAX_ASSOCIATIONS):
        resp = _check(
            api_put(
                token,
                f"/zones/{zone_id}/{_HOSTNAMES}",
                {"config": entries[i : i + _MAX_ASSOCIATIONS]},
            ),
            "hostname association",
        )
        result.extend(cast(list[dict[str, Any]], resp.get("result") or []))
    return result


def cert_subject_cn(pem: str) -> str:
    """Subject CN of a PEM cert via `openssl x509 -noout -subject`; "" if unparseable."""
    try:
        out = subprocess.run(
            ["openssl", "x509", "-noout", "-subject", "-nameopt", "multiline"],  # noqa: S607
            input=pem,
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        ).stdout
    except (subprocess.SubprocessError, OSError):
        return ""
    for line in out.splitlines():
        key, _, val = line.strip().partition("=")
        if key.strip() == "commonName":
            return val.strip()
    return ""


def _is_ours(cert: dict[str, Any], target_subject: str) -> bool:
    """True if the zone cert's subject CN equals the one we mint (`<fqdn> origin pull`)."""
    return cert_subject_cn(cert.get("certificate", "")) == target_subject


def _warn_other_cn(fqdn: str, cert_pem: str) -> None:
    """Say so when a later run will not take this certificate for one of ours."""
    cn = cert_subject_cn(cert_pem)
    if cn != f"{fqdn} origin pull":
        _err(
            f"WARNING: the certificate's subject CN is {cn or 'unreadable'!r}, not "
            f"'{fqdn} origin pull'. It will be listed as foreign: rotation leaves it active, and "
            "a later `tls apply` of a different certificate refuses while it is on the zone."
        )


def ensure_origin_pull(
    token: str,
    fqdn: str,
    cert_pem: str,
    key_pem: str,
    *,
    enable: bool = False, dry_run: bool = False) -> dict[str, Any]:
    """Idempotently ensure the cert is uploaded to fqdn's zone; with *enable*, turn AOP on.

    *enable* acts on the whole zone, so it is off unless asked for.

    Order matters: upload the target if absent, enable AOP and GET-verify it, and
    only THEN delete stale certs, and only once Cloudflare reports the target's
    `status` as `active` (still deploying, or `enable` off: they are listed in
    `kept_stale`; run again later). Deleting first would leave the zone with no
    active cert. Only certs whose subject CN equals
    `<fqdn> origin pull` (ours) are deleted; any other cert is reported in
    `foreign` and left alone. A cert already pending deletion is neither reused nor
    deleted; one Cloudflare refuses to delete (error 1433) stays in `kept_stale`.
    Cloudflare keeps one active origin-pull cert per
    zone, so stale ones of ours are removed to avoid HTTP 525 errors.
    """
    zone_id, zone = resolve_zone(token, fqdn)
    _warn_other_cn(fqdn, cert_pem)
    target = _norm_pem(cert_pem)
    certs = list_client_certs(token, zone_id)
    existing = next(
        (
            c for c in certs
            if _norm_pem(c.get("certificate", "")) == target
            and c.get("status") not in _BEING_DELETED
        ),
        None,
    )
    if dry_run:
        stale: list[str] = []
        others: list[str] = []
        for c in certs:
            if _norm_pem(c.get("certificate", "")) == target:
                continue
            if not _is_ours(c, f"{fqdn} origin pull"):
                others.append(c["id"])
            elif c.get("status") not in _BEING_DELETED:
                stale.append(c["id"])
        return {
            "dry_run": True,
            "zone_id": zone_id,
            "zone": zone,
            "cert_id": existing["id"] if existing else None,
            "would_upload": existing is None,
            "would_remove": stale if enable else [],  # once the target reports active
            "foreign": others,
            "would_enable": enable,
        }
    if existing is not None:
        cert_id, uploaded = existing["id"], False
    else:
        cert_id, uploaded = upload_client_cert(token, zone_id, cert_pem, key_pem), True

    enabled = False
    if enable:
        enabled = set_aop_enabled(token, zone_id, True)
        if not enabled or not get_aop_enabled(token, zone_id):
            raise RuntimeError("Cloudflare AOP enable not confirmed; stale certs left in place")

    target_subject = f"{fqdn} origin pull"
    stale_ids: list[str] = []
    foreign: list[str] = []
    for c in certs:
        if c.get("id") == cert_id or _norm_pem(c.get("certificate", "")) == target:
            continue
        if not _is_ours(c, target_subject):
            foreign.append(c["id"])
        elif c.get("status") not in _BEING_DELETED:
            stale_ids.append(c["id"])

    removed: list[str] = []
    refused: list[str] = []
    status: str | None = None
    if stale_ids and enable:
        status = next(
            (c.get("status") for c in list_client_certs(token, zone_id) if c.get("id") == cert_id),
            None,
        )
        if status == "active":
            for stale_id in stale_ids:
                deleted = _delete_unless_refused(delete_client_cert, token, zone_id, stale_id)
                (removed if deleted else refused).append(stale_id)
    kept = [i for i in stale_ids if i not in removed]
    waiting = [i for i in kept if i not in refused]
    if waiting:
        why = f"cert {cert_id} status is {status!r}, not 'active'" if enable else "enable is off"
        then = "Run again to remove them."
        if status == "deletion_timed_out":  # running again would only find the same stuck cert
            then = "It will not become active: issue a new client certificate, then run again."
        _err(f"NOTE: kept old certificate(s) {waiting}: {why}. {then}")
    return {
        "zone_id": zone_id,
        "zone": zone,
        "cert_id": cert_id,
        "uploaded": uploaded,
        "removed": removed,
        "kept_stale": kept,
        "cert_status": status,
        "foreign": foreign,
        "enabled": enabled,
    }


# --- per-hostname plan / apply / status -----------------------------------------------------
# Behind `cft tls plan|apply|status`.


class ZoneMismatch(RuntimeError):
    """The resolved zone is not the zone the caller said it expected."""


def zone_name(token: str, zone_id: str) -> str:
    resp = api_get(token, f"/zones/{zone_id}")
    result = cast(dict[str, Any], resp.get("result") or {})
    return str(result.get("name") or "")


def build_plan(
    token: str,
    fqdn: str,
    cert_pem: str,
    hostnames: list[str],
    expected_zone: str | None,
    *,
    allow_foreign: bool = False,
    scan_hostnames: list[str] | None = None,
) -> dict[str, Any]:
    """Read-only (GET) plan for per-hostname AOP. Never writes.

    `scan_hostnames` are names outside `hostnames` (a closed route an earlier run associated):
    those still bound to a stale certificate of ours are listed in `unbinds`, which apply voids
    before deleting that certificate. Both keys are ABSENT without scan names or without a stale
    certificate, keeping the digest unchanged. Scanned names bound to a certificate of ours that
    is already being deleted are listed in `bound_to_deleting`, a report apply does not act on.
    Nothing is read without scan names, or with neither kind of certificate.

    `allow_foreign` is the operator override (ALLOW_FOREIGN_ENV_KEY). Off (default): foreign
    certs set `apply_blocked`. On: they do not; when any exist the plan carries `zone_wide_impact`;
    and `foreign_override: true` is added so the approval digest binds the flag (the key is ABSENT
    when off, keeping the default-off digest unchanged)."""
    zone_id = resolve_zone_id(token, fqdn)
    resolved_name = zone_name(token, zone_id)
    if expected_zone is not None and resolved_name != expected_zone:
        raise ZoneMismatch(f"resolved zone {resolved_name!r} != expected {expected_zone!r}")
    target = _norm_pem(cert_pem)
    target_subject = f"{fqdn} origin pull"
    certs = list_hostname_certs(token, zone_id)
    going = {str(c.get("id")) for c in certs if c.get("status") in _BEING_DELETED}
    target_id = next(
        (
            c["id"] for c in certs
            if _norm_pem(c.get("certificate", "")) == target and str(c["id"]) not in going
        ),
        None,
    )
    rows: list[dict[str, Any]] = []
    our_ids: set[str] = set()
    deletes: list[str] = []
    foreign: list[str] = []
    for c in certs:
        cn = cert_subject_cn(c.get("certificate", ""))
        ours = cn == target_subject
        rows.append({"id": c.get("id"), "cn": cn, "ours": ours})
        if ours:
            our_ids.add(str(c.get("id")))
        if c.get("id") == target_id:
            continue
        if not ours:
            foreign.append(str(c.get("id")))  # even one being deleted still blocks apply
        elif str(c.get("id")) not in going:
            deletes.append(str(c.get("id")))
    rows.sort(key=lambda r: str(r["id"]))  # API list order must not change the digest
    current = get_hostname_config(token, zone_id, hostnames)
    # A host already bound to a cert that is neither our target nor one of ours is held by
    # someone else: never repoint it. The plan records it and apply refuses.
    conflicts = [
        {"hostname": h, "cert_id": current[h]["cert_id"]}
        for h in hostnames
        if current.get(h, {}).get("cert_id")
        and current[h]["cert_id"] != target_id
        and str(current[h]["cert_id"]) not in our_ids
    ]
    foreign_ids = sorted(foreign)
    foreign_desc = _describe_foreign(foreign_ids, rows)
    plan: dict[str, Any] = {
        "mode": "per-hostname",
        "zone_id": zone_id,
        "zone_name": resolved_name,
        "certs": rows,
        "target_cert_id": target_id,
        "target_cert_sha256": hashlib.sha256(target.encode()).hexdigest(),
        "conflicts": conflicts,
        "uploads": [] if target_id else [target_subject],
        "deletes": sorted(deletes),
        "foreign": foreign_ids,
        "apply_blocked": (
            FOREIGN_REFUSAL.format(ids=foreign_desc, key=ALLOW_FOREIGN_ENV_KEY, zone_id=zone_id)
            if foreign and not allow_foreign
            else None
        ),
        "hostnames": list(hostnames),
        "associations": {
            h: {
                "cert_id": current.get(h, {}).get("cert_id"),
                "enabled": current.get(h, {}).get("enabled"),
            }
            for h in hostnames
        },
        "zone_aop": get_aop_enabled(token, zone_id),
    }
    if allow_foreign:
        plan["foreign_override"] = True  # binds the flag state into plan_digest
        if foreign:
            plan["zone_wide_impact"] = IMPACT_LINE.format(ids=foreign_desc)
    scan = sorted({h for h in scan_hostnames or [] if h not in hostnames})
    dying = sorted(our_ids & going - {str(target_id)})
    if scan and (deletes or dying):  # one GET per name, so none when there is nothing to find
        if deletes:  # apply acts on this read, so a host that cannot be read stops the run
            seen = get_hostname_config(token, zone_id, scan)
            plan["scan_hostnames"] = scan
            plan["unbinds"] = _unbinds(seen, deletes)
        else:
            seen = _readable_hostname_config(token, zone_id, scan)
        if bound := _unbinds(seen, dying):
            plan["bound_to_deleting"] = bound
    return plan


def _readable_hostname_config(
    token: str, zone_id: str, hostnames: list[str]
) -> dict[str, dict[str, Any]]:
    """`get_hostname_config` for a report only: a host that cannot be read is noted and left out."""
    out: dict[str, dict[str, Any]] = {}
    for host in hostnames:
        try:
            out.update(get_hostname_config(token, zone_id, [host]))
        except (RuntimeError, OSError, ValueError) as exc:
            _err(f"NOTE: could not read {host}, so its binding is not reported: {exc}")
    return out


def _bound_to(entry: dict[str, Any], stale: list[str]) -> bool:
    """True when the association still binds its hostname to one of the `stale` certificates.

    Cloudflare keeps `cert_id` on a voided association (`enabled: null`), so that is not bound.
    """
    if str(entry.get("cert_id")) not in stale:
        return False
    return not ("enabled" in entry and entry["enabled"] is None)


def _unbinds(seen: dict[str, dict[str, Any]], stale: list[str]) -> list[dict[str, str]]:
    """`{hostname, cert_id}` of every scanned host bound to a stale certificate of ours."""
    return [
        {"hostname": host, "cert_id": str(entry["cert_id"])}
        for host, entry in sorted(seen.items())
        if _bound_to(entry, stale)
    ]


def _void_stale_bindings(
    token: str, zone_id: str, plan: dict[str, Any], after: dict[str, dict[str, Any]]
) -> tuple[list[dict[str, str]], set[str]]:
    """Void the planned `unbinds` still in place; return them and the certs a scan host still holds.

    The hosts are re-read first: one now bound to another certificate is left alone, and nothing
    the plan did not list is changed. Whether the PUT replaces the whole list is unverified, so
    each one re-sends the other bindings as they are: `after` (this run's verified associations)
    and the scanned ones.
    """
    scan: list[str] = plan.get("scan_hostnames") or []
    stale: list[str] = plan["deletes"]
    if not scan:
        return [], set()
    approved: list[dict[str, str]] = plan.get("unbinds") or []
    seen = get_hostname_config(token, zone_id, scan)
    bound = [r for r in _unbinds(seen, stale) if r in approved]
    keep = {  # without an `enabled` value a re-send would void, so those are left out
        h: e for h, e in (seen | after).items()
        if e.get("cert_id") and e.get("enabled") is not None
    }
    for cert_id in sorted({r["cert_id"] for r in bound}):
        hosts = [r["hostname"] for r in bound if r["cert_id"] == cert_id]
        set_hostname_associations(token, zone_id, cert_id, hosts, enabled=None, existing=keep)
        for host in hosts:  # a later PUT must not bind it again
            keep.pop(host, None)
    again = get_hostname_config(token, zone_id, scan)
    return bound, {str(e["cert_id"]) for e in again.values() if _bound_to(e, stale)}


def _describe_foreign(ids: list[str], rows: list[dict[str, Any]]) -> str:
    """`id (CN: <subject CN>)` per foreign cert; the CN is read from the listed certificate
    PEM and is reported as `unavailable` when the listing carried no parsable subject."""
    cn = {str(r["id"]): str(r.get("cn") or "") for r in rows}
    return ", ".join(f"{i} (CN: {cn.get(i) or 'unavailable'})" for i in ids)


_OV_KEY_LINE = re.compile(
    r"^(?P<indent>\s*)(?P<export>export\s+)?" + re.escape(ALLOW_FOREIGN_ENV_KEY) + r"(?P<eq>\s*=)"
)
_OV_NOT = "override NOT enabled"
# Separators other than LF / CRLF that other readers (universal newlines, str.splitlines, compose)
# treat differently from this parser: a hidden duplicate could ride behind one, so fail safe.
_OV_ODD_SEPARATOR = re.compile("\r(?!\n)|[\x0b\x0c\x85\u2028\u2029]")


def _ov_note(reason: str, source: str = "") -> str:
    where = f" ({source})" if source else ""
    return f"{ALLOW_FOREIGN_ENV_KEY}{where} {reason}; {_OV_NOT}"


def _ov_classify(value: str, source: str) -> tuple[str, str]:
    """(state, note) for one candidate value; state is absent | true | other | bad."""
    if value == "":
        return "absent", ""
    if "$" in value:
        return "bad", _ov_note("value uses variable expansion (not honoured)", source)
    if value != value.strip():
        return "bad", _ov_note("value is padded with whitespace", source)
    if value.lower() == "true":
        return "true", ""
    return "other", ""


def _ov_file_state(text: str | None) -> tuple[str, list[str]]:
    if not text:
        return "absent", []
    if text.startswith("\ufeff"):
        text = text[1:]
    if _OV_ODD_SEPARATOR.search(text):
        return "bad", [
            _ov_note(
                "env file contains a non-LF line separator (bare CR, VT, FF, NEL, U+2028/9)",
                "env file",
            )
        ]
    strict: list[str] = []
    notes: list[str] = []
    for line in text.split("\n"):
        line = line[:-1] if line.endswith("\r") else line
        if line.startswith(ALLOW_FOREIGN_ENV_KEY + "="):
            strict.append(line[len(ALLOW_FOREIGN_ENV_KEY) + 1 :])
            continue
        m = _OV_KEY_LINE.match(line)
        if m is None:
            continue
        if m.group("indent"):
            reason = "line is indented"
        elif m.group("export"):
            reason = "line uses an export prefix"
        else:
            reason = "line has whitespace around '='"
        notes.append(_ov_note(reason, "env file"))
    if len(strict) > 1:
        notes.append(f"{ALLOW_FOREIGN_ENV_KEY} appears more than once; {_OV_NOT}")
    if notes:
        return "bad", list(dict.fromkeys(notes))
    if not strict:
        return "absent", []
    raw = strict[0]
    if raw[:1] in ("'", '"'):
        end = raw.find(raw[0], 1)
        rest = raw[end + 1 :] if end > 0 else None
        if rest is None or (rest != "" and not re.fullmatch(r"\s+#.*", rest)):
            return "bad", [_ov_note("value has malformed quoting", "env file")]
        value = raw[1:end]
    else:
        value = re.sub(r"\s+#.*$", "", raw)
    state, note = _ov_classify(value, "env file")
    return state, ([note] if note else [])


def parse_foreign_override(file_text: str | None, proc_value: str | None) -> tuple[bool, list[str]]:
    """Strict reader for the safety-weakening override (cases: tests/aop_override_cases.json).

    Enabled ONLY when the key appears exactly once in the env file and/or the process
    environment carries it, every present source says exactly `true` (case-insensitive; one
    matching quote pair and an inline `  # comment` stripped; no padding, no `$` expansion,
    no `K = v`, no indent, no `export`), and the sources do not disagree. A duplicate or
    malformed line, a bad process value, or any file/process disagreement => NOT enabled,
    with a note naming the reason. Process env empty/unset and a missing or empty file are
    'absent'. Returns (enabled, notes)."""
    f_state, f_notes = _ov_file_state(file_text)
    if proc_value:
        p_state, p_note = _ov_classify(proc_value, "process environment")
    else:
        p_state, p_note = "absent", ""
    notes = f_notes + ([p_note] if p_note else [])
    if "bad" in (f_state, p_state):
        return False, notes
    if f_state == "absent" and p_state == "absent":
        return False, []
    present = [s for s in (f_state, p_state) if s != "absent"]
    if all(s == "true" for s in present):
        return True, []
    if len(present) == 2 and "true" in present and "other" in present:
        return False, [
            f"{ALLOW_FOREIGN_ENV_KEY} process environment and env file disagree; {_OV_NOT}"
        ]
    return False, []


def foreign_override_decision(env_path: str | Path | None = None) -> tuple[bool, list[str]]:
    """(enabled, notes) from the process environment and the --env-path file (see
    parse_foreign_override). An unreadable or undecodable file is not enabled, with a note."""
    text: str | None = None
    notes: list[str] = []
    if env_path and Path(env_path).exists():
        try:
            # bytes, not read_text: universal newlines would hide a bare CR from the parser
            text = Path(env_path).read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError):
            return False, [_ov_note("env file could not be read as UTF-8", "env file")]
    enabled, notes = parse_foreign_override(text, os.environ.get(ALLOW_FOREIGN_ENV_KEY))
    return enabled, notes


def foreign_override_enabled(env_path: str | Path | None = None) -> bool:
    return foreign_override_decision(env_path)[0]


FOREIGN_REFUSAL = (
    "foreign hostname certificate(s) exist on this zone ({ids}); the per-hostname PUT may replace "
    "the zone's whole association list and this tool only knows the associations of the "
    "hostnames you listed, so it cannot protect other hosts' associations. Apply is refused "
    "until the foreign certificates are gone or the operator sets {key}=true to accept the "
    "zone-wide impact (nothing foreign is ever deleted or modified either way). List them "
    "read-only with `cft tls plan` for this zone "
    "(the plan's `certs` rows carry each id and CN) "
    "or via the API: GET /zones/{zone_id}/origin_tls_client_auth/hostnames/certificates "
    "(described here, not executed)"
)

IMPACT_LINE = (
    "ZONE-WIDE IMPACT: foreign origin-pull certificate(s) {ids} exist; the associations PUT may "
    "replace the zone's hostname association list; override set by operator"
)


def plan_digest(plan: dict[str, Any]) -> str:
    """SHA-256 of the canonical JSON (sorted keys, no whitespace).

    `scan_hostnames` (the names read) is left out: the approval binds `unbinds`, the bindings
    found, so a name added to the scan between plan and apply does not void it.
    `bound_to_deleting` is left out too: apply writes nothing for it.
    """
    plan = {k: v for k, v in plan.items() if k not in ("scan_hostnames", "bound_to_deleting")}
    body = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(body.encode()).hexdigest()


def apply_plan(token: str, plan: dict[str, Any], cert_pem: str, key_pem: str) -> dict[str, Any]:
    """Upload, associate, verify via GET, then delete. Deletes only after verification, and
    only once every listed hostname reports the certificate as `active`."""
    zone_id = plan["zone_id"]
    hostnames: list[str] = plan["hostnames"]
    cert_id = plan["target_cert_id"]
    uploaded = False
    if cert_id is None:
        cert_id = upload_hostname_cert(token, zone_id, cert_pem, key_pem)
        uploaded = True
    existing = {
        h: e
        for h, e in get_hostname_config(token, zone_id, hostnames).items()
        if e.get("cert_id")  # {} (no association) must not be echoed back as enabled:null
    }
    set_hostname_associations(token, zone_id, cert_id, hostnames, enabled=True, existing=existing)
    after = get_hostname_config(token, zone_id, hostnames)
    bad = [
        h for h in hostnames
        if after.get(h, {}).get("cert_id") != cert_id or after.get(h, {}).get("enabled") is not True
    ]
    if bad:
        raise RuntimeError(f"association not confirmed for {bad}; stale certs left in place")
    deploying = [
        h for h in hostnames
        if after[h].get("cert_status") != "active" or after[h].get("status") != "active"
    ]
    # Only delete a stale cert no association we can see still references.
    referenced = {str(e.get("cert_id")) for e in after.values() if e.get("cert_id")}
    unbound: list[dict[str, str]] = []
    if not deploying:  # nothing is voided before the old certificate can go
        unbound, still_bound = _void_stale_bindings(token, zone_id, plan, after)
        referenced |= still_bound
    removed = [c for c in plan["deletes"] if c not in referenced]
    kept = [c for c in plan["deletes"] if c in referenced]
    kept_pending: list[str] = []
    if deploying and removed:
        kept_pending, removed = removed, []
        _err(
            f"NOTE: certificate not yet active for {deploying}; kept old certificate(s) "
            f"{kept_pending}. Plan and apply again once it is active."
        )
    refused = [
        cid for cid in removed
        if not _delete_unless_refused(delete_hostname_cert, token, zone_id, cid)
    ]
    removed = [c for c in removed if c not in refused]
    return {
        "zone_id": zone_id,
        "cert_id": cert_id,
        "uploaded": uploaded,
        "removed": removed,
        "kept_referenced": kept,
        "kept_pending_activation": kept_pending,
        "foreign": plan["foreign"],
        "associated": hostnames,
    } | ({"unbound": unbound} if unbound else {}) | ({"kept_refused": refused} if refused else {})


def _err(msg: str) -> None:
    print(msg, file=sys.stderr)


def _clean_hostnames(raw: list[str]) -> list[str] | None:
    """Stripped, lowercased, de-duplicated (order kept); None if any entry is blank."""
    out: list[str] = []
    for r in raw:
        h = r.strip().lower()
        if not h:
            return None
        if h not in out:
            out.append(h)
    return out


def _read_approval(store: EnvStore, key: str) -> str:
    """Approval digest from the env file, with these semantics: a quoted
    value is shlex-decoded (so a trailing `  # comment` after the quote is dropped), an
    unquoted one has an inline `<ws>#...` comment stripped."""
    val = (store.retrieve(key) or "").strip()
    if val[:1] in ("'", '"'):
        try:
            parts = shlex.split(val)
        except ValueError:
            return ""
        return parts[0].strip() if parts else ""
    return re.sub(r"\s+#.*$", "", val).strip()


def run_plan_apply(
    token: str,
    *,
    fqdn: str,
    cert_file: str | None,
    key_file: str | None,
    raw_hostnames: list[str] | None,
    expected_zone: str | None,
    apply: bool,
    plan_sha256: str | None,
    env_path: str | Path | None,
    approval_env_key: str = DEFAULT_APPROVAL_KEY,
    dry_run: bool = False,
    raw_scan_hostnames: list[str] | None = None,
) -> int:
    """Per-hostname --plan (apply=False) / --apply. Returns a process exit code.

    plan: GET only, prints {"plan", "plan_sha256"}. apply: re-plans, and writes only if the
    fresh digest equals the approved one (--plan-sha256, else `approval_env_key` in env_path,
    cleared after one successful apply). Not approved -> EXIT_PENDING, nothing written.
    """
    if not (cert_file and raw_hostnames and expected_zone):
        _err("ERROR: plan/apply need a cert file, --hostname and --expected-zone")
        return 1
    if apply and not key_file:
        _err("ERROR: apply needs a key file")
        return 1
    hostnames = _clean_hostnames(raw_hostnames)
    if hostnames is None:
        _err("ERROR: empty --hostname")
        return 1
    scan_hostnames = _clean_hostnames(raw_scan_hostnames or [])
    if scan_hostnames is None:
        _err("ERROR: empty --scan-hostname")
        return 1
    try:
        cert_pem = Path(cert_file).read_text(encoding="utf-8")
        key_pem = Path(key_file).read_text(encoding="utf-8") if apply and key_file else ""
    except OSError as exc:
        _err(f"ERROR: {exc}")
        return 1
    env_store = EnvStore(Path(env_path)) if env_path and Path(env_path).exists() else None
    _warn_other_cn(fqdn, cert_pem)
    override_on, override_notes = foreign_override_decision(env_path)
    for note in override_notes:
        _err(f"NOTE: {note}")
    try:
        plan = build_plan(
            token,
            fqdn,
            cert_pem,
            hostnames,
            expected_zone,
            allow_foreign=override_on,
            scan_hostnames=scan_hostnames,
        )
    except (RuntimeError, OSError, ValueError) as exc:  # ZoneMismatch is a RuntimeError
        _err(f"ERROR: {exc}")
        return 1
    for row in plan.get("bound_to_deleting", []):
        _err(
            f"NOTE: {row['hostname']} is still bound to our certificate {row['cert_id']}, which "
            "is being deleted. Pass it as --hostname to bind it to the current one."
        )
    digest = plan_digest(plan)
    if not apply:
        print(json.dumps({"plan": plan, "plan_sha256": digest}, sort_keys=True))
        if plan.get("zone_wide_impact"):
            _err(plan["zone_wide_impact"])
        if plan.get("apply_blocked"):
            _err(f"NOTE: --apply will refuse: {plan['apply_blocked']}")
        return 0
    if plan.get("apply_blocked"):
        _err(f"REFUSED: {plan['apply_blocked']}; nothing written")
        return 1
    if plan.get("zone_wide_impact"):
        _err(plan["zone_wide_impact"])
    approved = plan_sha256
    if not approved and env_store is not None:
        approved = _read_approval(env_store, approval_env_key)
    if approved != digest:
        # Only a digest is repeated: the approval key may name any variable, a token included.
        got = approved or "none"
        if approved and not re.fullmatch(r"[0-9a-f]{64}", approved):
            got = "a value that is not a plan digest"
        _err(f"PENDING: plan digest {digest} is not approved (got {got}); nothing written")
        return EXIT_PENDING
    if plan["conflicts"]:
        _err(f"ERROR: hostnames held by foreign certs: {plan['conflicts']}")
        return 1
    if dry_run:
        print(json.dumps({"dry_run": True, "plan": plan, "plan_sha256": digest}, sort_keys=True))
        return 0
    try:
        result = apply_plan(token, plan, cert_pem, key_pem)
    except (RuntimeError, OSError, ValueError) as exc:
        _err(f"ERROR: {exc}")
        return 1
    if env_store is not None:
        try:
            if _read_approval(env_store, approval_env_key) == digest:
                env_store.store(approval_env_key, "")
        except Exception as exc:  # noqa: BLE001
            _err(f"ERROR: applied but approval not cleared ({type(exc).__name__})")
            return 1
    print(json.dumps(result))
    return 0


def run_hostname_status(
    token: str,
    *,
    fqdn: str,
    raw_hostnames: list[str],
    expected_zone: str | None,
    cert_file: str | None,
) -> int:
    """Read-only per-hostname confirmation. hostnames_enabled is true only when EVERY listed
    hostname has an enabled association pointing at our cert (the cert_file target when given,
    else any hostname cert whose CN is ours)."""
    if not expected_zone:
        _err("ERROR: per-hostname status needs --expected-zone")
        return 1
    hostnames = _clean_hostnames(raw_hostnames)
    if hostnames is None:
        _err("ERROR: empty --hostname")
        return 1
    try:
        zone_id = resolve_zone_id(token, fqdn)
        resolved_name = zone_name(token, zone_id)
        if resolved_name != expected_zone:
            raise ZoneMismatch(f"resolved zone {resolved_name!r} != expected {expected_zone!r}")
        subject = f"{fqdn} origin pull"
        target = _norm_pem(Path(cert_file).read_text(encoding="utf-8")) if cert_file else ""
        # With a cert file a host counts only when bound to THE local target cert (an older cert
        # with the same CN does not); without it, fall back to the CN check.
        our_ids = {
            str(c.get("id"))
            for c in list_hostname_certs(token, zone_id)
            if (
                _norm_pem(c.get("certificate", "")) == target
                if target
                else cert_subject_cn(c.get("certificate", "")) == subject
            )
        }
        current = get_hostname_config(token, zone_id, hostnames)
    except (RuntimeError, OSError, ValueError) as exc:
        _err(f"ERROR: {exc}")
        return 1
    per_host = {
        h: bool(
            current.get(h, {}).get("enabled") is True
            and str(current.get(h, {}).get("cert_id")) in our_ids
        )
        for h in hostnames
    }
    print(
        json.dumps(
            {
                "zone_id": zone_id,
                "hostnames": per_host,
                "hostnames_enabled": all(per_host.values()),
            },
            sort_keys=True,
        )
    )
    return 0
