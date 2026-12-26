# ruff: noqa: S101  # assert is the correct pytest assertion idiom
"""End-to-end checks for `cft certmanager preflight`.

All urllib calls are mocked; tests run fully offline.
"""
from __future__ import annotations

import io
import json
import urllib.error
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from cloudflare_toolkit import cli


def main(argv: list[str]) -> int:
    return cli.main(["certmanager", "preflight", *argv])


# ── Helpers ────────────────────────────────────────────────────────────────────

def _resp(data: dict[str, Any]) -> MagicMock:
    """Return a context-manager mock whose .read() yields JSON bytes."""
    cm = MagicMock()
    cm.__enter__ = MagicMock(return_value=cm)
    cm.__exit__ = MagicMock(return_value=False)
    cm.read = MagicMock(return_value=json.dumps(data).encode())
    return cm


def _http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        url="https://api.cloudflare.com/",
        code=code,
        msg=f"HTTP {code}",
        hdrs={},  # type: ignore[arg-type]
        fp=io.BytesIO(b'{"errors":[]}'),
    )


_TOKEN_VERIFY_OK = {
    "success": True,
    "result": {"id": "tok123", "status": "active"},
}
_ZONE_ACTIVE = {
    "success": True,
    "result": [{"id": "zone456", "status": "active", "paused": False}],
}
_ZONE_PAUSED = {
    "success": True,
    "result": [{"id": "zone456", "status": "active", "paused": True}],
}
_TOKEN_DETAIL_DNS_WRITE = {
    "success": True,
    "result": {
        "policies": [
            {"permission_groups": [{"name": "DNS Write", "id": "pg1"}]}
        ]
    },
}
_TOKEN_DETAIL_NO_DNS = {
    "success": True,
    "result": {
        "policies": [
            {"permission_groups": [{"name": "Cache Purge", "id": "pg2"}]}
        ]
    },
}
_A_RECORDS_NONE: dict[str, Any] = {"success": True, "result": []}
_A_RECORDS_HIGH_TTL: dict[str, Any] = {
    "success": True,
    "result": [{"ttl": 3600, "content": "1.2.3.4"}],
}
_TXT_CREATE_OK: dict[str, Any] = {
    "success": True,
    "result": {"id": "rec789", "type": "TXT"},
}
_TXT_DELETE_OK: dict[str, Any] = {"success": True, "result": {}}


# ── Test 1: Happy path ─────────────────────────────────────────────────────────

def test_happy_path_all_pass() -> None:
    """All six checks pass; exit code 0."""
    side_effects = [
        _resp(_TOKEN_VERIFY_OK),      # CHECK 1: token verify
        _resp(_ZONE_ACTIVE),           # CHECK 2: zone exists
        _resp(_TOKEN_DETAIL_DNS_WRITE),# CHECK 4: token detail
        _resp(_A_RECORDS_NONE),        # CHECK 5: TTL
    ]
    with patch("urllib.request.urlopen", side_effect=side_effects):
        result = main(["--fqdn", "example.net", "--token", "test-token"])  # noqa: S106
    assert result == 0


# ── Test 2: Zone paused ────────────────────────────────────────────────────────

def test_zone_paused_warn_exit_2() -> None:
    """Zone paused → CHECK 3 WARN, overall WARN, exit 2: challenges will fail."""
    side_effects = [
        _resp(_TOKEN_VERIFY_OK),
        _resp(_ZONE_PAUSED),
        _resp(_TOKEN_DETAIL_DNS_WRITE),
        _resp(_A_RECORDS_NONE),
    ]
    with patch("urllib.request.urlopen", side_effect=side_effects):
        result = main(["--fqdn", "example.net", "--token", "test-token"])  # noqa: S106
    assert result == 2


def test_zone_paused_warn_appears_in_json(capsys: pytest.CaptureFixture[str]) -> None:
    """Zone paused → CHECK 3 WARN visible in JSON output."""
    side_effects = [
        _resp(_TOKEN_VERIFY_OK),
        _resp(_ZONE_PAUSED),
        _resp(_TOKEN_DETAIL_DNS_WRITE),
        _resp(_A_RECORDS_NONE),
    ]
    with patch("urllib.request.urlopen", side_effect=side_effects):
        result = main(["--fqdn", "example.net", "--token", "test-token", "--json"])  # noqa: S106
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert result == 2
    assert data["overall"] == "WARN"
    paused_check = next(c for c in data["checks"] if c["name"] == "Zone not paused")
    assert paused_check["status"] == "WARN"


# ── Test 3: Token missing DNS Write ───────────────────────────────────────────

def test_no_dns_write_permission_fail_exit_1() -> None:
    """Token lacks DNS Write → CHECK 4 FAIL, exit 1."""
    side_effects = [
        _resp(_TOKEN_VERIFY_OK),
        _resp(_ZONE_ACTIVE),
        _resp(_TOKEN_DETAIL_NO_DNS),
        _resp(_A_RECORDS_NONE),
    ]
    with patch("urllib.request.urlopen", side_effect=side_effects):
        result = main(["--fqdn", "example.net", "--token", "test-token"])  # noqa: S106
    assert result == 1


# ── Test 4: Token verify fails (401) ──────────────────────────────────────────

def test_token_verify_401_check1_fail_exit_1() -> None:
    """Token verify returns 401 → CHECK 1 FAIL, exit 1 (not exit 2)."""
    with patch("urllib.request.urlopen", side_effect=[_http_error(401)]):
        result = main(["--fqdn", "example.net", "--token", "bad-token"])  # noqa: S106
    assert result == 1


def test_token_verify_401_json(capsys: pytest.CaptureFixture[str]) -> None:
    """Token verify 401 → JSON has CHECK 1 FAIL."""
    with patch("urllib.request.urlopen", side_effect=[_http_error(401)]):
        result = main(["--fqdn", "example.net", "--token", "bad-token", "--json"])  # noqa: S106
    data = json.loads(capsys.readouterr().out)
    assert result == 1
    assert data["overall"] == "FAIL"
    assert data["checks"][0]["name"] == "Token valid"
    assert data["checks"][0]["status"] == "FAIL"


# ── Test 5: --write-probe creates+deletes record ───────────────────────────────

def test_write_probe_creates_and_deletes() -> None:
    """--write-probe creates then deletes TXT record; exit 0. Verifies DELETE fired."""
    side_effects = [
        _resp(_TOKEN_VERIFY_OK),
        _resp(_ZONE_ACTIVE),
        _resp(_TOKEN_DETAIL_DNS_WRITE),
        _resp(_A_RECORDS_NONE),
        _resp(_TXT_CREATE_OK),         # CHECK 6: POST create
        _resp(_TXT_DELETE_OK),         # CHECK 6: DELETE
    ]
    with patch("urllib.request.urlopen", side_effect=side_effects) as mock_open:
        result = main(["--fqdn", "example.net", "--token", "test-token", "--write-probe"])  # noqa: S106
    assert result == 0
    # Verify the POST was issued with the correct TXT record body.
    methods = [c.args[0].get_method() for c in mock_open.call_args_list]
    assert "POST" in methods, "POST (TXT create) was never issued"
    assert "DELETE" in methods, "DELETE (TXT cleanup) was never issued"
    post_call = next(c for c in mock_open.call_args_list if c.args[0].get_method() == "POST")
    body = json.loads(post_call.args[0].data)
    assert body["type"] == "TXT"
    assert body["name"] == "_acme-challenge-preflight.example.net"
    assert body["content"] == "preflight-test"
    assert body["ttl"] == 60


# ── Test 6: --write-probe POST fails ──────────────────────────────────────────

def test_store_error_is_printed(capsys: pytest.CaptureFixture[str]) -> None:
    """A store that cannot be built is reported, not mistaken for an empty one."""
    with patch("cloudflare_toolkit.cred_store.platform.system", return_value="Linux"):
        result = main(["--fqdn", "example.net", "--store", "keyring"])
    assert result == 2
    err = capsys.readouterr().err
    assert "credential store unavailable" in err
    assert "no secure headless backend" in err


def test_write_probe_post_fails_exit_1() -> None:
    """--write-probe POST fails → CHECK 6 FAIL, exit 1."""
    side_effects = [
        _resp(_TOKEN_VERIFY_OK),
        _resp(_ZONE_ACTIVE),
        _resp(_TOKEN_DETAIL_DNS_WRITE),
        _resp(_A_RECORDS_NONE),
        _http_error(400),              # CHECK 6: POST fails
    ]
    with patch("urllib.request.urlopen", side_effect=side_effects):
        result = main(["--fqdn", "example.net", "--token", "test-token", "--write-probe"])  # noqa: S106
    assert result == 1


def test_write_probe_delete_fails_warn(capsys: pytest.CaptureFixture[str]) -> None:
    """--write-probe DELETE fails → CHECK 6 WARN (create succeeded, cleanup failed)."""
    side_effects = [
        _resp(_TOKEN_VERIFY_OK),
        _resp(_ZONE_ACTIVE),
        _resp(_TOKEN_DETAIL_DNS_WRITE),
        _resp(_A_RECORDS_NONE),
        _resp(_TXT_CREATE_OK),   # POST succeeds
        _http_error(403),        # DELETE fails
    ]
    with patch("urllib.request.urlopen", side_effect=side_effects):
        result = main(["--fqdn", "example.net", "--token", "test-token", "--write-probe", "--json"])  # noqa: S106
    data = json.loads(capsys.readouterr().out)
    assert result == 0  # WARN is not FAIL, so exit 0
    write_check = next(c for c in data["checks"] if c["name"] == "Write access verified")
    assert write_check["status"] == "WARN"
    assert "manually" in write_check["detail"]


# ── Test 7: CHECK 4 returns 403 (can't read token scopes) ─────────────────────

def test_check4_403_becomes_warn() -> None:
    """GET /user/tokens/{id} returns 403 → CHECK 4 WARN (not FAIL)."""
    side_effects = [
        _resp(_TOKEN_VERIFY_OK),
        _resp(_ZONE_ACTIVE),
        _http_error(403),              # CHECK 4: 403
        _resp(_A_RECORDS_NONE),
    ]
    with patch("urllib.request.urlopen", side_effect=side_effects):
        result = main(["--fqdn", "example.net", "--token", "test-token"])  # noqa: S106
    assert result == 2  # DNS Write was not proven


def test_check4_403_warn_in_json(capsys: pytest.CaptureFixture[str]) -> None:
    """CHECK 4 403 → WARN visible in JSON."""
    side_effects = [
        _resp(_TOKEN_VERIFY_OK),
        _resp(_ZONE_ACTIVE),
        _http_error(403),
        _resp(_A_RECORDS_NONE),
    ]
    with patch("urllib.request.urlopen", side_effect=side_effects):
        main(["--fqdn", "example.net", "--token", "test-token", "--json"])  # noqa: S106
    data = json.loads(capsys.readouterr().out)
    dns_check = next(c for c in data["checks"] if c["name"] == "Token has DNS Write")
    assert dns_check["status"] == "WARN"
    assert "API Tokens Read" in dns_check["detail"]


# ── Test 8: --json flag ────────────────────────────────────────────────────────

def test_json_output_structure(capsys: pytest.CaptureFixture[str]) -> None:
    """--json emits valid JSON with 'checks' array and 'overall' key."""
    side_effects = [
        _resp(_TOKEN_VERIFY_OK),
        _resp(_ZONE_ACTIVE),
        _resp(_TOKEN_DETAIL_DNS_WRITE),
        _resp(_A_RECORDS_HIGH_TTL),
    ]
    with patch("urllib.request.urlopen", side_effect=side_effects):
        result = main(["--fqdn", "example.net", "--token", "test-token", "--json"])  # noqa: S106
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert result == 0
    assert "overall" in data
    assert "checks" in data
    assert isinstance(data["checks"], list)
    assert len(data["checks"]) >= 1
    for check in data["checks"]:
        assert "name" in check
        assert "status" in check
        assert "detail" in check
    assert data["fqdn"] == "example.net"
    ttl_check = next(c for c in data["checks"] if c["name"] == "Record TTL acceptable")
    assert ttl_check["status"] == "WARN"
    assert data["overall"] == "WARN"
