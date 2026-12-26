# ruff: noqa: S101  (assert is the pytest assertion idiom — S101 is a test-file false positive)
"""End-to-end checks for `cft token audit`."""
from __future__ import annotations

import json
import urllib.error
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from cloudflare_toolkit import cli
from cloudflare_toolkit.cli.token import REQUIRED_SCOPES


def _audit(argv: list[str]) -> int:
    return cli.main(["token", "audit", *argv])


# ── helpers ────────────────────────────────────────────────────────────────────

def _resp(payload: dict[str, Any]) -> MagicMock:
    """Build a context-manager-compatible urlopen mock response."""
    m = MagicMock()
    m.__enter__.return_value = m
    m.read.return_value = json.dumps(payload).encode()
    return m


_VERIFY_OK: dict[str, Any] = {
    "success": True,
    "result": {"id": "tok123", "status": "active"},
}

_DETAIL_ALL_PERMS: dict[str, Any] = {
    "success": True,
    "result": {
        "policies": [
            {
                "permission_groups": [
                    {"name": "Zone Read", "id": "a1"},
                    {"name": "DNS Write", "id": "a2"},
                    {"name": "Zone Settings Write", "id": "a3"},
                    {"name": "Analytics Read", "id": "a4"},
                    {"name": "SSL and Certificates Write", "id": "a5"},
                ],
                "resources": {},
            }
        ]
    },
}

_DETAIL_PARTIAL_PERMS: dict[str, Any] = {
    "success": True,
    "result": {
        "policies": [
            {
                "permission_groups": [
                    {"name": "Zone Read", "id": "a1"},
                    {"name": "DNS Write", "id": "a2"},
                    # Zone Settings Write and Analytics Read are absent.
                ],
                "resources": {},
            }
        ]
    },
}


# ── test 1: happy path — all scopes present, exit 0 ───────────────────────────

def test_happy_path_all_scopes() -> None:
    with patch("urllib.request.urlopen") as mock_open:
        mock_open.side_effect = [_resp(_VERIFY_OK), _resp(_DETAIL_ALL_PERMS)]
        rc = _audit(["--token", "fake-token"])  # noqa: S106
    assert rc == 0
    assert mock_open.call_count == 2


# ── test 2: missing scopes — exit 1, correct MISSING list ─────────────────────

def test_missing_scopes(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("urllib.request.urlopen") as mock_open:
        mock_open.side_effect = [_resp(_VERIFY_OK), _resp(_DETAIL_PARTIAL_PERMS)]
        rc = _audit(["--token", "fake-token"])  # noqa: S106
    assert rc == 1
    out = capsys.readouterr().out
    assert "MISSING: Zone Settings Write" in out
    assert "MISSING: Analytics Read" in out


# ── test 3: verify returns 401 — exit 2 ───────────────────────────────────────

def test_verify_401_exits_2() -> None:
    http_error = urllib.error.HTTPError(
        url="https://api.cloudflare.com/client/v4/user/tokens/verify",
        code=401,
        msg="Unauthorized",
        hdrs={},  # type: ignore[arg-type]
        fp=None,
    )
    with patch("urllib.request.urlopen", side_effect=http_error):
        rc = _audit(["--token", "bad-token"])  # noqa: S106
    assert rc == 2


# ── test 3b: URLError (network failure) — exit 2, no double-print ─────────────

def test_verify_url_error_exits_2() -> None:
    url_error = urllib.error.URLError("connection refused")
    with patch("urllib.request.urlopen", side_effect=url_error):
        rc = _audit(["--token", "fake-token"])  # noqa: S106
    assert rc == 2


# ── test 4: token not in store — exit 2 ───────────────────────────────────────

def test_token_not_in_store_exits_2(tmp_path: Path) -> None:
    # Use an empty .env file so EnvStore.retrieve returns None.
    empty_env = tmp_path / ".env"
    empty_env.write_text("")
    with patch("urllib.request.urlopen") as mock_open:
        rc = _audit(["--store", "env", "--env-path", str(empty_env)])
    assert rc == 2
    mock_open.assert_not_called()


# ── test 5: --json flag — output is valid NDJSON ──────────────────────────────

def test_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("urllib.request.urlopen") as mock_open:
        mock_open.side_effect = [_resp(_VERIFY_OK), _resp(_DETAIL_ALL_PERMS)]
        rc = _audit(["--token", "fake-token", "--json"])  # noqa: S106
    assert rc == 0
    out = capsys.readouterr().out.strip()
    lines = out.splitlines()
    # One JSON object per use case.
    assert len(lines) == len(REQUIRED_SCOPES)
    parsed = [json.loads(line) for line in lines]
    use_cases = {row["use_case"] for row in parsed}
    assert use_cases == set(REQUIRED_SCOPES.keys())
    for row in parsed:
        assert "required" in row
        assert "missing" in row
        assert "ok" in row


# ── test 6: aop scope registered correctly ────────────────────────────────────

def test_aop_scope_present() -> None:
    assert REQUIRED_SCOPES["aop"] == ["Zone Read", "SSL and Certificates Write"]
