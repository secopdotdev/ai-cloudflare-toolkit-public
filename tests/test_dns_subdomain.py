# ruff: noqa: S101, S106, ANN001, ANN201, E501
# pyright: basic
"""`cft dns create|delete` on a subdomain must find the zone that holds it."""
from __future__ import annotations

import io
import json
from unittest.mock import patch

import pytest

from cloudflare_toolkit.cli.__main__ import main as cft


class ZoneFake:
    """Matches zone names exactly, like Cloudflare does."""

    def __init__(self, record_name="app.example.com") -> None:
        self.record_name = record_name
        self.calls: list[tuple[str, str]] = []

    def __call__(self, req, timeout=None) -> io.BytesIO:
        method, path = req.get_method(), req.full_url.split("/client/v4", 1)[1]
        self.calls.append((method, path))
        result: object = {"id": "new1"}
        if path.startswith("/zones?"):
            name = path.split("name=")[1].split("&")[0]
            result = [{"id": "zone1", "name": name}] if name == "example.com" else []
        elif method == "GET":
            result = [{"id": "rec1", "name": self.record_name, "type": "CNAME", "content": "lb"}]
        return io.BytesIO(json.dumps({"success": True, "result": result}).encode())


@pytest.fixture(autouse=True)
def _token_from_env_file(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("CLOUDFLARE_API_TOKEN", raising=False)
    env = tmp_path / "creds.env"
    env.write_text("CLOUDFLARE_API_TOKEN=fake-token\n")
    env.chmod(0o600)
    monkeypatch.chdir(tmp_path)


_CRED = ["--store", "env", "--env-path", "creds.env"]


def test_create_subdomain(capsys):
    fake = ZoneFake()
    with patch("urllib.request.urlopen", fake):
        assert cft(["dns", "create", "--fqdn", "app.example.com", "--target", "lb.example.net", "--yes", *_CRED]) == 0
    assert ("POST", "/zones/zone1/dns_records") in fake.calls


def test_delete_subdomain(capsys):
    fake = ZoneFake()
    with patch("urllib.request.urlopen", fake):
        assert cft(["dns", "delete", "--fqdn", "app.example.com", "--yes", *_CRED]) == 0
    assert ("DELETE", "/zones/zone1/dns_records/rec1") in fake.calls


def test_delete_refuses_a_record_with_another_name(capsys):
    """If the API ignores the name filter, nothing is deleted."""
    fake = ZoneFake(record_name="other.example.com")
    with patch("urllib.request.urlopen", fake):
        assert cft(["dns", "delete", "--fqdn", "app.example.com", *_CRED]) == 1
    assert [m for m, _ in fake.calls if m != "GET"] == []


@pytest.mark.parametrize("name", ["", "nope.invalid"])
def test_unknown_zone_writes_nothing(name, capsys):
    fake = ZoneFake()
    with patch("urllib.request.urlopen", fake):
        assert cft(["dns", "delete", "--fqdn", name, *_CRED]) == 1
    assert [m for m, _ in fake.calls if m != "GET"] == []
