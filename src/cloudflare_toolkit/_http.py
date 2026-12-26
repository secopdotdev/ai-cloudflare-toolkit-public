"""_http.py — Shared Cloudflare HTTP helpers (stdlib-only, backoff retry on 429/5xx)."""
from __future__ import annotations

import json
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from cloudflare_toolkit.cred_store import value_problem

_CF_API_BASE = "https://api.cloudflare.com/client/v4"

_RETRY_CODES = frozenset({429, 500, 502, 503, 504})
_MAX_RETRIES = 3
_BACKOFF_SECONDS = 5  # doubles on each retry: 5, 10, 20


def auth_headers(token: str) -> dict[str, str]:
    """The request headers for *token*; raises `ValueError`, not quoting it, if unsendable."""
    # urllib rejects a header holding CR/LF with a message that quotes it, token included.
    if problem := value_problem("the Cloudflare API token", token):
        raise ValueError(problem)
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def _send(req: urllib.request.Request, *, retries_5xx: int = _MAX_RETRIES) -> dict[str, Any]:
    """Send *req*, backing off and retrying on 429 and (up to *retries_5xx* times) 5xx."""
    for attempt in range(_MAX_RETRIES + 1):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
                return json.loads(resp.read())  # type: ignore[no-any-return]
        except urllib.error.HTTPError as exc:
            limit = _MAX_RETRIES if exc.code == 429 else retries_5xx
            if exc.code not in _RETRY_CODES or attempt >= limit:
                raise
            time.sleep(_BACKOFF_SECONDS * 2**attempt)
    raise RuntimeError("unreachable")  # pragma: no cover


def api_get(token: str, path: str) -> dict[str, Any]:
    """GET from the CF REST API, retrying transient errors."""
    url = f"{_CF_API_BASE}{path}"
    return _send(urllib.request.Request(url, headers=auth_headers(token)))  # noqa: S310


def api_post(token: str, path: str, body: dict[str, Any]) -> dict[str, Any]:
    """POST to the CF REST API, retrying 429; a 5xx only once, as a create is not idempotent."""
    req = urllib.request.Request(  # noqa: S310
        f"{_CF_API_BASE}{path}",
        data=json.dumps(body).encode(),
        method="POST",
        headers=auth_headers(token),
    )
    return _send(req, retries_5xx=1)


def api_patch(token: str, path: str, body: dict[str, Any]) -> dict[str, Any]:
    """PATCH to the CF REST API, retrying transient errors."""
    req = urllib.request.Request(  # noqa: S310
        f"{_CF_API_BASE}{path}",
        data=json.dumps(body).encode(),
        method="PATCH",
        headers=auth_headers(token),
    )
    return _send(req)


def api_put(token: str, path: str, body: dict[str, Any]) -> dict[str, Any]:
    """PUT to the CF REST API, retrying transient errors."""
    req = urllib.request.Request(  # noqa: S310
        f"{_CF_API_BASE}{path}",
        data=json.dumps(body).encode(),
        method="PUT",
        headers=auth_headers(token),
    )
    return _send(req)


def api_delete(token: str, path: str) -> dict[str, Any]:
    """DELETE from the CF REST API (no retry — deletes are not idempotent-safe to retry blindly)."""
    url = f"{_CF_API_BASE}{path}"
    req = urllib.request.Request(  # noqa: S310
        url, method="DELETE", headers=auth_headers(token)
    )
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
        return json.loads(resp.read())  # type: ignore[no-any-return]


def api_graphql(token: str, query: str, variables: dict[str, Any]) -> dict[str, Any]:
    """POST to the CF GraphQL API (a read), retrying transient errors."""
    url = f"{_CF_API_BASE}/graphql"
    payload = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(url, data=payload, headers=auth_headers(token))  # noqa: S310
    return _send(req)


def api_result(data: dict[str, Any], what: str) -> Any:  # noqa: ANN401 -- result shape per endpoint
    """Return `result` of a successful answer; else raise naming only *what* and the errors."""
    if not data.get("success"):
        raise RuntimeError(f"{what} failed: {data.get('errors')}")
    return data.get("result")


def api_list(token: str, path: str, params: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """GET every page of a list endpoint."""
    items: list[dict[str, Any]] = []
    for page in range(1, 201):
        query = urllib.parse.urlencode({**(params or {}), "page": page, "per_page": 50})
        data = api_get(token, f"{path}?{query}")
        batch: list[dict[str, Any]] = api_result(data, f"listing {path}") or []
        items.extend(batch)
        info: dict[str, Any] = data.get("result_info") or {}
        if "total_pages" in info:
            done = page >= info["total_pages"]
        elif "total_count" in info:
            done = len(items) >= info["total_count"]
        else:
            done = len(batch) < info.get("per_page", 50)
        if done or not batch:
            return items
    # A partial list would let a name look unique or absent when it is not.
    raise RuntimeError(f"listing {path} did not end after 200 pages")


def zone_candidates(domain: str) -> list[str]:
    """Names that may be *domain*'s zone, longest first; never the last label alone."""
    labels = domain.rstrip(".").split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def _dns_name(name: str) -> str:
    """*name* as compared: lower-case, Unicode (NFC) labels, no trailing dot.

    `xn--` labels are decoded rather than names encoded: Python's `idna` codec is IDNA 2003,
    which rewrites a sharp s or final sigma and refuses some right-to-left labels.
    """
    labels: list[str] = []
    for label in name.rstrip(".").lower().split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except UnicodeError:
                pass
        labels.append(unicodedata.normalize("NFC", label))
    return ".".join(labels)


def zones_named(zones: list[dict[str, Any]], name: str) -> list[dict[str, Any]]:
    """The zones of a listing that are *name*: a server that ignored the filter picks none."""
    wanted = _dns_name(name)
    return [z for z in zones if _dns_name(str(z.get("name", name))) == wanted]


def resolve_zone_id(token: str, domain: str) -> str:
    """The id of `resolve_zone`."""
    return resolve_zone(token, domain)[0]


def resolve_zone(token: str, domain: str) -> tuple[str, str]:
    """``(id, name)`` of the active zone holding *domain*, trying the longest suffix first.

    Raises `RuntimeError` on a `success: false` answer rather than trying a parent zone.
    """
    for name in zone_candidates(domain):
        data = api_get(token, f"/zones?name={name}&status=active")
        if data.get("success") is False:
            raise RuntimeError(f"Zone lookup for {name!r} failed: {data.get('errors')}")
        zones = zones_named(data.get("result") or [], name)
        if zones:
            return str(zones[0]["id"]), name
    raise ValueError(f"No Cloudflare zone found for {domain!r}")
