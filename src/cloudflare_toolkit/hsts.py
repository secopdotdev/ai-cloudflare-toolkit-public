"""hsts.py — Cloudflare HSTS policy automation.

The API control for edge HSTS lives under SSL/TLS -> Edge Certificates -> HSTS; this module
automates that setting so new zones get the policy without manual dashboard clicks. Whether
Cloudflare replaces, appends to or passes through the origin's own Strict-Transport-Security
header is unverified, so send the same value from the origin and every outcome yields an
identical effective policy.

The target is a staged policy: 6 months (15552000s), with includeSubDomains and nosniff, and
no preload (preload is hard to undo in browsers and Cloudflare requires 12 months for it).
"""

from __future__ import annotations

import os
import sys
import urllib.error
from collections.abc import Callable, Mapping
from typing import Any, cast

from ._http import api_get, api_patch, resolve_zone, resolve_zone_id

_HSTS_TARGET = {
    "enabled": True,
    "max_age": 15552000,
    "include_subdomains": True,
    "nosniff": True,
    "preload": False,
}
# Operator opt-out: only the literal `false` (any case) switches HSTS management off.
OPTOUT_HSTS_KEY = "CLOUDFLARE_ZONE_MANAGE_HSTS"


#: The complete disabled policy: every field is sent, so nothing from the old one survives.
HSTS_DISABLED: dict[str, Any] = {
    "enabled": False,
    "max_age": 0,
    "include_subdomains": False,
    "nosniff": False,
    "preload": False,
}


def read_hsts(token: str, fqdn: str) -> tuple[str, dict[str, Any]]:
    """Return ``(zone_id, strict_transport_security)`` for *fqdn*'s zone (GET only)."""
    zone_id = resolve_zone_id(token, fqdn)
    return zone_id, _read_policy(token, zone_id)


def _read_policy(token: str, zone_id: str) -> dict[str, Any]:
    current = api_get(token, f"/zones/{zone_id}/settings/security_header")
    # An unreadable policy must not be taken for a disabled one.
    if not current.get("success"):
        raise RuntimeError(f"CF HSTS read failed: {current.get('errors')}")
    node: Any = current
    for key in ("result", "value", "strict_transport_security"):
        node = cast(dict[str, Any], node).get(key)
        if not isinstance(node, dict):
            raise RuntimeError(
                "CF HSTS read failed: the answer has no strict_transport_security "
                f"({key} is not an object)"
            )
    sts = cast(dict[str, Any], node)
    if type(sts.get("max_age")) is not int:  # bool is an int subclass, and is not a max_age
        raise RuntimeError("CF HSTS read failed: the answer's max_age is not an integer")
    return sts


def _weakened(sts: Mapping[str, Any]) -> list[str]:
    """What applying the target would take away from the live policy *sts*."""
    if sts.get("enabled") is False:  # no header is sent, so there is nothing to take away
        return []
    lost = [k for k in ("include_subdomains", "preload") if sts.get(k) and not _HSTS_TARGET[k]]
    if (sts.get("max_age") or 0) > _HSTS_TARGET["max_age"]:
        lost.append("max_age")
    return lost


def disable_hsts(token: str, zone_id: str) -> None:
    """Turn HSTS off for the zone."""
    resp = api_patch(
        token,
        f"/zones/{zone_id}/settings/security_header",
        {"value": {"strict_transport_security": HSTS_DISABLED}},
    )
    if not resp.get("success"):
        raise RuntimeError(f"CF HSTS PATCH failed: {resp.get('errors')}")


def hsts_opted_out(env: Mapping[str, str] | None = None) -> bool:
    """True when CLOUDFLARE_ZONE_MANAGE_HSTS is the literal `false` in *env* (default: environ)."""
    source = os.environ if env is None else env
    return (source.get(OPTOUT_HSTS_KEY) or "").strip().lower() == "false"


def apply_hsts(
    token: str,
    fqdn: str,
    env: Mapping[str, str] | None = None,
    *,
    dry_run: bool = False,
    allow_downgrade: bool = False,
    approve: Callable[[str], bool] | None = None,
) -> bool:
    """Ensure the HSTS policy for *fqdn*'s zone matches ``_HSTS_TARGET``.

    Returns ``True`` if a PATCH was issued, ``False`` if already at target, if *approve* (called
    with a description of the write) said no, or if the operator opted out
    (``CLOUDFLARE_ZONE_MANAGE_HSTS=false`` in *env*, default ``os.environ``: nothing is read or
    written and ``SKIPPED by operator opt-out`` is printed). Raises on unrecoverable API errors,
    and, unless *allow_downgrade*, when the write would lower ``max_age`` or drop ``preload`` or
    ``includeSubDomains`` of the live policy.

    The token (``CLOUDFLARE_API_TOKEN``) must have ``Zone.Zone Settings:Edit``
    permission scope — the API returns 403 without it.
    """
    if hsts_opted_out(env):
        print(f"SKIPPED by operator opt-out: HSTS (security_header) ({OPTOUT_HSTS_KEY}=false)")
        return False

    zone_id, zone = resolve_zone(token, fqdn)
    where = f"zone {zone} ({zone_id})"

    try:
        sts = _read_policy(token, zone_id)
    except urllib.error.HTTPError as exc:
        if exc.code == 403:
            print(
                "CF API 403 on /zones/.../settings/security_header.\n"
                "The token is missing Zone.Zone Settings:Edit permission.\n"
                "Add it via dashboard → My Profile → API Tokens → edit.",
                file=sys.stderr,
            )
            raise
        raise

    if all(sts.get(k) == v for k, v in _HSTS_TARGET.items()):
        print(
            f"HSTS already at target in {where}: max_age={sts.get('max_age')} "
            f"include_subdomains={sts.get('include_subdomains')} "
            f"nosniff={sts.get('nosniff')} preload={sts.get('preload')}"
        )
        return False

    if not allow_downgrade and (lost := _weakened(sts)):
        raise RuntimeError(
            f"the HSTS policy of {where} is stronger than the target; applying it would weaken "
            f"{', '.join(lost)} (current {sts}). Nothing written; pass --allow-downgrade to do it."
        )

    action = f"update HSTS in {where}: {sts} -> {_HSTS_TARGET}"
    if dry_run:
        print(f"[dry-run] would {action}")
        return False
    if approve is not None and not approve(action):
        return False

    resp = api_patch(
        token,
        f"/zones/{zone_id}/settings/security_header",
        {"value": {"strict_transport_security": _HSTS_TARGET}},
    )
    if not resp.get("success"):
        errors = resp.get("errors") or resp
        raise RuntimeError(f"CF HSTS PATCH failed: {errors}")

    new_result: dict[str, Any] = resp.get("result") or {}
    new_value: dict[str, Any] = new_result.get("value") or {}
    new_sts: dict[str, Any] = new_value.get("strict_transport_security") or {}
    print(
        f"HSTS updated in {where}: max_age={new_sts.get('max_age')} "
        f"include_subdomains={new_sts.get('include_subdomains')} "
        f"nosniff={new_sts.get('nosniff')} preload={new_sts.get('preload')}"
    )
    return True
