"""dns.py — Minimal Cloudflare DNS API client (stdlib-only)."""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from cloudflare_toolkit._http import auth_headers, zones_named

_BASE = "https://api.cloudflare.com/client/v4"


class CloudflareClient:
    """Minimal Cloudflare DNS API client (stdlib-only, no third-party deps)."""

    def __init__(self, token: str) -> None:
        self.token = token

    def _request(
        self, method: str, path: str, body: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        url = f"{_BASE}/{path.lstrip('/')}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(  # noqa: S310  # URL is always the hardcoded CF API base
            url, data=data, method=method, headers=auth_headers(self.token),
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310
                return json.loads(resp.read())  # type: ignore[no-any-return]
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")
            raise RuntimeError(f"HTTP {exc.code} {method} {url}: {detail}") from exc

    def get_zone_id(self, domain: str) -> str:
        """Return the Cloudflare zone ID for *domain*."""
        resp = self._request("GET", f"/zones?name={domain}&status=active")
        zones = zones_named(resp.get("result") or [], domain)
        if not resp.get("success") or not zones:
            raise RuntimeError(f"Zone not found for domain: {domain}")
        return zones[0]["id"]

    def find_zone_id(self, fqdn: str) -> str:
        """The id of `find_zone`."""
        return self.find_zone(fqdn)[0]

    def find_zone(self, fqdn: str) -> tuple[str, str]:
        """``(id, name)`` of the zone holding *fqdn*, trying the longest suffix first.

        Raises `RuntimeError` on a `success: false` answer rather than trying a parent zone.
        """
        labels = fqdn.rstrip(".").split(".")
        for start in range(len(labels) - 1):
            name = ".".join(labels[start:])
            resp = self._request("GET", f"/zones?name={name}&status=active")
            if resp.get("success") is False:
                raise RuntimeError(f"Zone lookup for {name!r} failed: {resp.get('errors')}")
            zones = zones_named(resp.get("result") or [], name)
            if zones:
                return str(zones[0]["id"]), name
        raise RuntimeError(f"Zone not found for domain: {fqdn}")

    def get_dns_records(self, zone_id: str, domain: str) -> dict[str, list[str]]:
        """Return ``{subdomain: [record_types]}`` for all DNS records in the zone."""
        records: dict[str, list[str]] = {}
        page = 1
        while True:
            data = self._request(
                "GET", f"/zones/{zone_id}/dns_records?per_page=100&page={page}"
            )
            # A refused listing is not an empty zone.
            if not data.get("success"):
                raise RuntimeError(f"Listing records of {domain!r} failed: {data.get('errors')}")
            for r in data.get("result", []):
                name: str = r["name"]
                rtype: str = r["type"]
                if name == domain:
                    sub: str = "@"
                elif name.endswith(f".{domain}"):
                    sub = name[: -(len(domain) + 1)]
                else:
                    sub = name
                records.setdefault(sub, []).append(rtype)
            info_page: dict[str, Any] = data.get("result_info") or {}
            if page >= info_page.get("total_pages", 1):
                break
            page += 1
        return records

    def find_dns_records(
        self, zone_id: str, fqdn: str, record_type: str
    ) -> list[dict[str, Any]]:
        """Every record of *record_type* named exactly *fqdn*.

        Name and type are compared here too: a server that ignored a filter must not cost a record.
        """
        wanted = fqdn.rstrip(".").lower()
        records: list[dict[str, Any]] = []
        page = 1
        while True:
            query = urllib.parse.urlencode(
                {"type": record_type, "name": fqdn, "per_page": 100, "page": page}
            )
            data = self._request("GET", f"/zones/{zone_id}/dns_records?{query}")
            if not data.get("success"):
                raise RuntimeError(f"Record lookup for {fqdn!r} failed: {data.get('errors')}")
            records.extend(data.get("result") or [])
            info: dict[str, Any] = data.get("result_info") or {}
            if page >= info.get("total_pages", 1):
                break
            page += 1
        return [
            r for r in records
            if str(r.get("name", "")).lower() == wanted and r.get("type") == record_type
        ]

    def create_record(
        self, zone_id: str, record_type: str, fqdn: str, content: str,
        *, proxied: bool = True, ttl: int = 1,
    ) -> dict[str, Any]:
        """Create a record whose value is the single string *content*. *ttl* 1 means automatic."""
        return self._request("POST", f"/zones/{zone_id}/dns_records", {
            "type":    record_type,
            "name":    fqdn,
            "content": content,
            "proxied": proxied,
            "ttl":     ttl,
        })

    def create_cname(
        self, zone_id: str, fqdn: str, target: str, proxied: bool = True
    ) -> dict[str, Any]:
        """Create a CNAME record. *fqdn* is the full record name (e.g. ``'svc.example.com'``)."""
        return self.create_record(zone_id, "CNAME", fqdn, target, proxied=proxied)

    def update_dns_record(
        self, zone_id: str, record_id: str, changes: dict[str, Any]
    ) -> dict[str, Any]:
        """Change only the fields in *changes* of one record."""
        return self._request("PATCH", f"/zones/{zone_id}/dns_records/{record_id}", changes)

    def delete_dns_record(self, zone_id: str, record_id: str) -> dict[str, Any]:
        """Delete a DNS record by its Cloudflare record ID."""
        return self._request("DELETE", f"/zones/{zone_id}/dns_records/{record_id}")
