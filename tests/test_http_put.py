# ruff: noqa: S101  (assert is the pytest assertion idiom — S101 is a test-file false positive)
"""Tests for cloudflare_toolkit._http.api_put."""
from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

from cloudflare_toolkit import _http


def _resp(payload: dict) -> MagicMock:  # type: ignore[type-arg]
    m = MagicMock()
    m.__enter__.return_value = m
    m.read.return_value = json.dumps(payload).encode()
    m.status = 200
    return m


def test_api_put_sends_put_with_bearer_and_body() -> None:
    captured: dict[str, object] = {}

    def fake_urlopen(req: object, timeout: object = None) -> MagicMock:
        import urllib.request  # noqa: PLC0415
        assert isinstance(req, urllib.request.Request)  # noqa: S101
        captured["method"] = req.get_method()
        captured["url"] = req.full_url
        captured["auth"] = req.get_header("Authorization")
        captured["body"] = req.data
        return _resp({"success": True, "result": {"enabled": True}})

    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        out = _http.api_put(
            "tok123",
            "/zones/Z/origin_tls_client_auth/settings",
            {"enabled": True},
        )

    assert captured["method"] == "PUT"
    assert str(captured["url"]).endswith("/zones/Z/origin_tls_client_auth/settings")
    assert captured["auth"] == "Bearer tok123"
    assert json.loads(captured["body"]) == {"enabled": True}  # type: ignore[arg-type]
    assert out["result"]["enabled"] is True
