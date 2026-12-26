"""`--verify` passes only for a token Cloudflare reports as active."""
from __future__ import annotations

from typing import Any

import pytest

from cloudflare_toolkit import broker


@pytest.mark.parametrize(("status", "ok"), [("active", True), ("disabled", False)])
def test_verify_requires_an_active_token(
    monkeypatch: pytest.MonkeyPatch, status: str, ok: bool
) -> None:
    reply = {"success": True, "result": {"status": status}}

    def fake(url: str, token: str) -> dict[str, Any]:
        return reply

    monkeypatch.setattr(broker, "_http_get", fake)
    assert broker._verify_token("fake") is ok  # pyright: ignore[reportPrivateUsage]
