"""token_policy.py — what a token's verify and detail answers let it do.

One reading shared by `cft token audit` and `cft certmanager preflight`. It fails
closed: a refused or self-contradicting answer, and a `deny` that cannot be read,
mean nothing is held. A `deny` can be limited to some resources; it still removes
the name, so a permission may be reported missing but never held when it is denied.
The resources and IP conditions of an `allow` are not read (`NOT_CHECKED`).
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

#: The name messages use for "may read its own policies".
TOKEN_READ = "API Tokens Read"  # noqa: S105 -- a permission group name, not a credential
ACCOUNT_TOKEN_READ = "Account API Tokens Read"  # noqa: S105 -- a permission group name

#: Printed with every verdict built on these answers.
NOT_CHECKED = "resources and IP conditions not checked"

_WRITE_SUFFIXES = (" Write", " Edit", ":Edit")
_READ_SUFFIXES = (" Read", ":Read")


@dataclass(frozen=True)
class Permissions:
    """The permission group names a token holds, and those a `deny` took from it."""

    held: frozenset[str] = frozenset()
    denied: frozenset[str] = frozenset()
    #: Why nothing can be said about the token; `held` is then empty.
    unknown: str | None = None


def token_read_name(*, account: bool) -> str:
    """The group that lets a user or account token read its own details."""
    return ACCOUNT_TOKEN_READ if account else TOKEN_READ


def accepted_names(name: str) -> tuple[str, ...]:
    """The groups that each satisfy *name*; the first is the one messages use."""
    if name == "DNS Write":
        return (name, "DNS:Edit")
    return (name,)


def _is_denied(name: str, denied: set[str]) -> bool:
    """A denied read also removes the write; a denied write leaves the read."""
    if name in denied:
        return True
    for suffix in _WRITE_SUFFIXES:
        if name.endswith(suffix):
            base = name.removesuffix(suffix)
            return any(base + other in denied for other in _READ_SUFFIXES + _WRITE_SUFFIXES)
    return False


def _reply_problem(reply: Mapping[str, Any]) -> str | None:
    """Why a token detail answer says nothing about what the token may do."""
    if not reply.get("success"):
        return f"the token detail read was refused: {reply.get('errors')}"
    detail: Mapping[str, Any] = reply.get("result") or {}
    if (status := detail.get("status")) not in (None, "active"):
        return f"the token detail says status={status}"
    if problem := not_before_problem(detail.get("not_before")):
        return f"the token detail says {problem}"
    return None


def read_permissions(reply: Mapping[str, Any]) -> Permissions:
    """Read a whole token detail answer.

    Only an `allow` policy (or one with no `effect`) grants. A group of any other
    policy that has no name is looked up by id among the allowed groups.
    """
    if problem := _reply_problem(reply):
        return Permissions(unknown=problem)
    detail: Mapping[str, Any] = reply.get("result") or {}
    allowed: set[str] = set()
    names_by_id: dict[str, set[str]] = {}
    denying: list[dict[str, Any]] = []
    policies: list[dict[str, Any]] = detail.get("policies") or []
    for policy in policies:
        groups: list[dict[str, Any]] = policy.get("permission_groups") or []
        if policy.get("effect", "allow") != "allow":
            if not groups:
                return Permissions(unknown="a deny policy names no permission group")
            denying.extend(groups)
            continue
        for group in groups:
            if name := group.get("name"):
                allowed.add(name)
                if group_id := group.get("id"):
                    names_by_id.setdefault(group_id, set()).add(name)

    denied: set[str] = set()
    for group in denying:
        if name := group.get("name"):
            denied.add(name)
            continue
        group_id = group.get("id")
        found = names_by_id.get(group_id) if group_id else None
        if not found:
            return Permissions(
                unknown=(
                    f"a deny policy has a permission group with no name (id: {group_id!r}) "
                    "that no allow policy names"
                )
            )
        denied |= found

    removed = frozenset(name for name in allowed if _is_denied(name, denied))
    return Permissions(held=frozenset(allowed) - removed, denied=removed)


def not_before_problem(value: object, now: datetime | None = None) -> str | None:
    """Why a token with this `not_before` cannot be used yet, or None if it can.

    A value that is not a timestamp with a time zone counts as "cannot be used".
    """
    if value is None:
        return None
    try:
        start = datetime.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        start = None
    if start is None or start.tzinfo is None:
        return f"not_before cannot be read: {value!r}"
    if start > (now or datetime.now(UTC)):
        return f"not_before={value} is in the future"
    return None
