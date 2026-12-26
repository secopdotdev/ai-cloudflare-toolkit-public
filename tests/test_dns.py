# ruff: noqa: S101  (assert is the pytest assertion idiom — S101 is a test-file false positive)
"""Tests for `cloudflare_toolkit.dns.CloudflareClient`.

Covers `create_cname` and `delete_dns_record` with mocked `urllib.request.urlopen`.
"""
from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock, patch

from cloudflare_toolkit.dns import CloudflareClient


def _resp(payload: dict[str, Any]) -> MagicMock:
    """Build a context-manager-compatible urlopen mock response."""
    m = MagicMock()
    m.__enter__.return_value = m
    m.read.return_value = json.dumps(payload).encode()
    return m


_RECORD: dict[str, Any] = {
    "id": "rec123",
    "type": "CNAME",
    "name": "sub.example.com",
    "content": "other.example.com",
    "proxied": True,
}

_FOUND: dict[str, Any] = {"success": True, "result": [_RECORD]}


# ── create_cname ─────────────────────────────────────────────────────────────────

def test_create_cname_defaults_to_proxied_true() -> None:
    client = CloudflareClient("fake-token")  # noqa: S106
    with patch("urllib.request.urlopen", return_value=_resp(_FOUND)) as mock_open:
        client.create_cname("zone123", "sub.example.com", "other.example.com")
    request = mock_open.call_args[0][0]
    body = json.loads(request.data)
    assert body["proxied"] is True
    assert body["type"] == "CNAME"
    assert body["name"] == "sub.example.com"
    assert body["content"] == "other.example.com"


def test_create_cname_honors_proxied_false() -> None:
    client = CloudflareClient("fake-token")  # noqa: S106
    with patch("urllib.request.urlopen", return_value=_resp(_FOUND)) as mock_open:
        client.create_cname(
            "zone123", "sub.example.com", "other.example.com", proxied=False
        )
    request = mock_open.call_args[0][0]
    body = json.loads(request.data)
    assert body["proxied"] is False


def test_create_cname_returns_response_dict() -> None:
    client = CloudflareClient("fake-token")  # noqa: S106
    with patch("urllib.request.urlopen", return_value=_resp(_FOUND)):
        resp = client.create_cname("zone123", "sub.example.com", "other.example.com")
    assert resp == _FOUND


# ── delete_dns_record ────────────────────────────────────────────────────────────

def test_delete_dns_record_calls_delete_method() -> None:
    client = CloudflareClient("fake-token")  # noqa: S106
    with patch(
        "urllib.request.urlopen", return_value=_resp({"success": True})
    ) as mock_open:
        resp = client.delete_dns_record("zone123", "rec123")
    request = mock_open.call_args[0][0]
    assert request.get_method() == "DELETE"
    assert "zone123/dns_records/rec123" in request.full_url
    assert resp == {"success": True}
