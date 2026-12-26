# ruff: noqa: S101, S105, S106, ANN001, ANN201, ANN204, E501
# pyright: basic
"""`--dry-run` must never write: every command, with a token from stdin or from the store.

The fake API raises on POST/PUT/PATCH/DELETE and records every request.
"""
from __future__ import annotations

import io
import json
import sys
from unittest.mock import patch

import pytest

from cloudflare_toolkit.cli.__main__ import main as cft

_PEM = "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n"
_OLD_PEM = "-----BEGIN CERTIFICATE-----\nOLD\n-----END CERTIFICATE-----\n"


class FakeApi:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def __call__(self, req, timeout=None):
        method, url = req.get_method(), req.full_url
        self.calls.append((method, url))
        if method != "GET":
            raise AssertionError(f"dry run wrote: {method} {url}")
        return io.BytesIO(json.dumps(self._body(url)).encode())

    @staticmethod
    def _body(url: str) -> dict:
        path = url.split("/client/v4", 1)[1]
        result: object = {}
        if path.startswith("/zones?"):
            name = path.split("name=")[1].split("&")[0]
            result = [{"id": "zone1", "name": name, "status": "active", "paused": False}] if name == "example.com" else []
        elif "/dns_records" in path:
            result = [{"id": "rec1", "name": "example.com", "type": "CNAME", "content": "lb", "ttl": 60}]
        elif path.endswith("/settings/security_header"):
            result = {"value": {"strict_transport_security": {"enabled": False, "max_age": 0}}}
        elif path.endswith("/origin_tls_client_auth/settings"):
            result = {"enabled": True}
        elif path.endswith("/origin_tls_client_auth"):
            result = [{"id": "old1", "certificate": _OLD_PEM, "issuer": "x", "status": "active"}]
        elif path == "/user/tokens/verify":
            result = {"id": "tok1", "status": "active"}
        elif path.startswith("/user/tokens/"):
            result = {"policies": [{"permission_groups": [{"name": "DNS Write"}]}]}
        return {"success": True, "result": result}


@pytest.fixture
def api(monkeypatch, tmp_path):
    for var in ("CLOUDFLARE_API_TOKEN", "CF_API_TOKEN", "CLOUDFLARE_ORIGIN_TLS_RW_TOKEN", "CF_ORIGIN_TLS_RW_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    fake = FakeApi()
    with patch("urllib.request.urlopen", fake):
        yield fake


@pytest.fixture
def pems(tmp_path):
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    cert.write_text(_PEM)
    key.write_text("-----BEGIN PRIVATE KEY-----\nY\n-----END PRIVATE KEY-----\n")
    return ["--cert-file", str(cert), "--key-file", str(key)]


@pytest.fixture(params=["stdin", "stored"])
def cred(request, monkeypatch, tmp_path):
    if request.param == "stdin":
        monkeypatch.setattr(sys, "stdin", io.StringIO("fake-token\n"))
        return ["--token-stdin"]
    env = tmp_path / "creds.env"
    env.write_text("CLOUDFLARE_API_TOKEN=fake-token\n")
    env.chmod(0o600)
    return ["--store", "env", "--env-path", str(env)]


def test_dns_create(api, cred, capsys):
    assert cft(["dns", "create", "--fqdn", "example.com", "--target", "lb.example.net", "--dry-run", *cred]) == 0
    assert "would create CNAME" in capsys.readouterr().out


def test_dns_delete(api, cred, capsys):
    assert cft(["dns", "delete", "--fqdn", "example.com", "--dry-run", *cred]) == 0
    assert "would delete CNAME" in capsys.readouterr().out


def test_hsts_apply(api, cred, capsys):
    assert cft(["hsts", "apply", "--fqdn", "example.com", "--dry-run", *cred]) == 0
    assert "would update HSTS" in capsys.readouterr().out


def test_tls_provision(api, cred, pems, capsys):
    assert cft(["tls", "provision", "--fqdn", "example.com", "--enable", "--dry-run", *pems, *cred]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["dry_run"] is True
    assert out["would_upload"] is True
    assert out["would_enable"] is True


def test_tls_disable(api, cred, capsys):
    assert cft(["tls", "disable", "--fqdn", "example.com", "--dry-run", *cred]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out == {
        "dry_run": True, "zone_id": "zone1", "zone": "example.com",
        "aop_enabled": True, "would_set_aop_enabled": False,
    }


def test_certmanager_write_probe(api, cred, capsys):
    cft(["certmanager", "preflight", "--fqdn", "example.com", "--write-probe", "--dry-run", *cred])
    assert "would create and delete TXT" in capsys.readouterr().out


def test_firewall_ingest_writes_no_files(api, cred, tmp_path, capsys):
    log, state = tmp_path / "events.log", tmp_path / "state.json"
    args = ["firewall", "ingest", "--fqdn", "example.com", "--log-path", str(log), "--state-path", str(state), "--dry-run", *cred]
    assert cft(args) == 0
    assert not log.exists()
    assert not state.exists()
    assert api.calls == []
    assert "would" in capsys.readouterr().out


def test_firewall_ingest_dry_run_without_a_token_fails_like_a_real_run(api, tmp_path, capsys):
    args = ["firewall", "ingest", "--fqdn", "example.com", "--store", "process-env"]
    real = (cft(args), capsys.readouterr().err)
    assert real[0] != 0
    rc = cft([*args, "--dry-run"])
    captured = capsys.readouterr()
    assert (rc, captured.err) == real
    assert "would" not in captured.out
    assert api.calls == []
