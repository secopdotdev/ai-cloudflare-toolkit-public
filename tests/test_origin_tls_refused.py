"""Only an HTTP 400 whose sole error is 1433 counts as Cloudflare refusing a delete."""
from __future__ import annotations

import io
import json
import urllib.error
from email.message import Message

import pytest

from cloudflare_toolkit import origin_tls


@pytest.mark.parametrize(
    ("status", "errors"),
    [(403, [{"code": 10000}, {"code": 1433}]), (403, [{"code": 1433}]), (400, ["1433"])],
)
def test_other_failures_are_not_read_as_a_refusal(
    monkeypatch: pytest.MonkeyPatch, status: int, errors: list[object]
) -> None:
    def fail(token: str, path: str) -> dict[str, object]:
        body = io.BytesIO(json.dumps({"success": False, "errors": errors}).encode())
        raise urllib.error.HTTPError("https://x", status, "no", Message(), body)

    monkeypatch.setattr(origin_tls, "api_delete", fail)
    with pytest.raises(urllib.error.HTTPError):
        origin_tls.delete_client_cert("tok", "zone1", "held")
