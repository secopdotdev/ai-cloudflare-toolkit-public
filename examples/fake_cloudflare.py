"""A canned Cloudflare API for running the examples offline.

`install()` replaces `urllib.request.urlopen`, so nothing leaves the process, and replaces the
token in the environment with a placeholder, which is read from there on every platform. A request
it does not know raises `RuntimeError`.
"""
from __future__ import annotations

import io
import json
import os
import re
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from cloudflare_toolkit import cred_store

PLACEHOLDER_TOKEN = "example-placeholder-not-a-token"  # noqa: S105
ZONE = "example.com"
ZONE_ID = "zone0example"

_RECORDS = [
    {"id": "rec1", "type": "A", "name": ZONE, "content": "192.0.2.10", "proxied": True},
    {"id": "rec2", "type": "CNAME", "name": f"app.{ZONE}", "content": ZONE, "proxied": True},
]
_EVENT = {
    "action": "block",
    "clientIP": "198.51.100.7",
    "clientCountryName": "ZZ",
    "clientRequestHTTPHost": ZONE,
    "clientRequestPath": "/wp-login.php",
    "datetime": "2026-01-01T00:00:00Z",
    "rayName": "ray0example",
    "ruleId": "rule0example",
    "source": "firewallCustom",
    "userAgent": "example",
}
_HSTS = {"enabled": False, "max_age": 0, "include_subdomains": False, "nosniff": False}


def _result(method: str, path: str, query: dict[str, str]) -> Any:  # noqa: ANN401 -- JSON
    zone = f"/zones/{ZONE_ID}"
    if method == "POST" and path == "/graphql":
        return None
    if method == "GET":
        if path == "/zones":
            return [{"id": ZONE_ID, "name": ZONE}] if query.get("name") == ZONE else []
        if path == zone:  # a second firewall run re-reads its cached zone id
            return {"id": ZONE_ID, "name": ZONE}
        if path == f"{zone}/dns_records":
            return [
                r for r in _RECORDS
                if query.get("name", r["name"]) == r["name"]
                and query.get("type", r["type"]) == r["type"]
            ]
        if path == f"{zone}/settings/security_header":
            return {"value": {"strict_transport_security": _HSTS}}
        if path == f"{zone}/origin_tls_client_auth":
            return []
        if path == f"{zone}/origin_tls_client_auth/settings":
            return {"enabled": False}
        if path == "/user/tokens/verify":
            return {"status": "active"}
    raise RuntimeError(f"fake Cloudflare API: no answer for {method} {path}")


def _urlopen(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
    url = urllib.parse.urlsplit(request.full_url)
    path = re.sub(r"^/client/v4", "", url.path)
    result = _result(request.get_method(), path, dict(urllib.parse.parse_qsl(url.query)))
    if path == "/graphql":
        body: dict[str, Any] = {
            "data": {"viewer": {"zones": [{"firewallEventsAdaptive": [_EVENT]}]}},
            "errors": None,
        }
    else:
        body = {"success": True, "errors": [], "result": result, "result_info": {"total_pages": 1}}
    return io.BytesIO(json.dumps(body).encode())


def _select_store(service_name: str, env_path: Path | None = None) -> cred_store.CredStore:
    """`auto` without the OS keyring: the named .env file, else the process environment."""
    return cred_store.EnvStore(env_path) if env_path else cred_store.ProcessEnvStore()


def install() -> None:
    """Route every request in this process to the fake, and never use the OS keyring."""
    urllib.request.urlopen = _urlopen  # type: ignore[assignment]
    cred_store.auto_select_store = _select_store
    os.environ["CLOUDFLARE_API_TOKEN"] = PLACEHOLDER_TOKEN
