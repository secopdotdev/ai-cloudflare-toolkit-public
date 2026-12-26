"""Tests for `cft token` -- the store, verify and audit verbs (cli/token.py).

Follows the mocking pattern established in `tests/test_cli_dns.py` and
`tests/test_cli_token_audit.py`: `patch("urllib.request.urlopen")` with `MagicMock`
context-manager responses, `capsys` for stdout/stderr capture, and a constructed
`argparse.Namespace` passed directly to each `_cmd_*` function.
"""
from __future__ import annotations

import argparse
import io
import json
import sys
import urllib.error
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from cloudflare_toolkit.cli import main
from cloudflare_toolkit.cli import token as cli_token

# ── helpers ────────────────────────────────────────────────────────────────────

def _resp(payload: dict[str, Any]) -> MagicMock:
    """Build a context-manager-compatible urlopen mock response."""
    m = MagicMock()
    m.__enter__.return_value = m
    m.read.return_value = json.dumps(payload).encode()
    return m


def _store_namespace(**overrides: Any) -> argparse.Namespace:  # noqa: ANN401
    defaults: dict[str, Any] = {
        "zone_id": "zone123",
        "token": None,
        "token_stdin": False,
        "store": "env",
        "env_path": None,
        "dry_run": False,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


def _verify_namespace(**overrides: Any) -> argparse.Namespace:  # noqa: ANN401
    defaults: dict[str, Any] = {
        "account_id": None,
        "token": "fake-token",  # noqa: S106
        "token_stdin": False,
        "store": "auto",
        "env_path": None,
        "dry_run": False,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


def _audit_namespace(**overrides: Any) -> argparse.Namespace:  # noqa: ANN401
    defaults: dict[str, Any] = {
        "account_id": None,
        "use_case": None,
        "json": False,
        "token": "fake-token",  # noqa: S106
        "token_stdin": False,
        "store": "auto",
        "env_path": None,
        "dry_run": False,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


# ── store ────────────────────────────────────────────────────────────────────

def test_store_from_stdin_stores_both_values(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_path = tmp_path / ".env"
    env_path.write_text("")
    monkeypatch.setattr(sys, "stdin", io.StringIO("stdin-token-value\n"))
    args = _store_namespace(token_stdin=True, env_path=env_path)

    rc = cli_token._cmd_store(args)  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001

    assert rc == 0
    content = env_path.read_text()
    assert "CLOUDFLARE_API_TOKEN=stdin-token-value" in content
    assert "CLOUDFLARE_ZONE_ID=zone123" in content


def test_store_with_no_token_supplied_exits_usage_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    args = _store_namespace()  # no --token, no --token-stdin

    rc = cli_token._cmd_store(args)  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001

    assert rc == 2
    stderr = capsys.readouterr().err
    assert "--token or --token-stdin is required" in stderr
    # Proves store's error text is its own, not verify's shared "no token available".
    assert "no token available" not in stderr


def test_store_dry_run_does_not_write_the_store(tmp_path: Path) -> None:
    env_path = tmp_path / ".env"
    env_path.write_text("")
    args = _store_namespace(token="argv-token", env_path=env_path, dry_run=True)  # noqa: S106

    rc = cli_token._cmd_store(args)  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001

    assert rc == 0
    assert env_path.read_text() == ""


# ── verify ───────────────────────────────────────────────────────────────────

_VERIFY_OK: dict[str, Any] = {
    "success": True,
    "result": {"id": "tok123", "status": "active"},
}


def test_verify_no_token_available_exits_usage_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("CLOUDFLARE_API_TOKEN", raising=False)
    args = _verify_namespace(token=None, store="process-env")

    with patch("urllib.request.urlopen") as mock_open:
        rc = cli_token._cmd_verify(args)  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001

    assert rc == 2
    mock_open.assert_not_called()
    assert "no token available" in capsys.readouterr().err


def test_verify_success_exits_ok_and_prints_status(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with patch("urllib.request.urlopen", return_value=_resp(_VERIFY_OK)):
        rc = cli_token._cmd_verify(_verify_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001

    assert rc == 0
    assert "active" in capsys.readouterr().out


def test_verify_401_exits_failure(capsys: pytest.CaptureFixture[str]) -> None:
    http_error = urllib.error.HTTPError(
        url="https://api.cloudflare.com/client/v4/user/tokens/verify",
        code=401,
        msg="Unauthorized",
        hdrs={},  # type: ignore[arg-type]
        fp=None,
    )
    with patch("urllib.request.urlopen", side_effect=http_error):
        rc = cli_token._cmd_verify(_verify_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001

    assert rc == 1
    assert "FAILED" in capsys.readouterr().err


def test_main_dispatches_token_verify_end_to_end(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("urllib.request.urlopen", return_value=_resp(_VERIFY_OK)):
        rc = main(["token", "verify", "--token", "fake-token"])  # noqa: S106

    assert rc == 0
    assert "active" in capsys.readouterr().out


@pytest.mark.parametrize("result", [{"status": "disabled"}, {"status": "expired"}, {}, None])
def test_verify_of_a_token_that_is_not_active_fails(
    result: dict[str, str] | None, capsys: pytest.CaptureFixture[str]
) -> None:
    reply = {"success": True, "result": result}
    with patch("urllib.request.urlopen", return_value=_resp(reply)):
        rc = cli_token._cmd_verify(_verify_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001

    captured = capsys.readouterr()
    assert rc == 1
    assert "OK" not in captured.out
    assert f"FAILED — status={(result or {}).get('status', 'unknown')}" in captured.err


# ── audit ────────────────────────────────────────────────────────────────────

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
                ],
                "resources": {},
            }
        ]
    },
}


def test_audit_account_token_uses_account_endpoints() -> None:
    with patch(
        "urllib.request.urlopen", side_effect=[_resp(_VERIFY_OK), _resp(_DETAIL_ALL_PERMS)]
    ) as urlopen:
        rc = main(["token", "audit", "--account-id", "acct1", "--token", "fake-token"])  # noqa: S106

    assert rc == 0
    urls = [c.args[0].full_url for c in urlopen.call_args_list]
    assert urls[0].endswith("/accounts/acct1/tokens/verify")
    assert "/accounts/acct1/tokens/" in urls[1]


def test_audit_account_owned_token_without_account_id_says_what_to_pass(
    capsys: pytest.CaptureFixture[str],
) -> None:
    http_error = urllib.error.HTTPError(
        url="https://api.cloudflare.com/client/v4/user/tokens/verify",
        code=401,
        msg="Unauthorized",
        hdrs={},  # type: ignore[arg-type]
        fp=None,
    )
    with patch("urllib.request.urlopen", side_effect=http_error):
        rc = main(["token", "audit", "--token", "cfat_fake"])  # noqa: S106

    assert rc == 2
    assert "--account-id" in capsys.readouterr().err


def test_audit_all_scopes_held_exits_ok(capsys: pytest.CaptureFixture[str]) -> None:
    with patch(
        "urllib.request.urlopen",
        side_effect=[_resp(_VERIFY_OK), _resp(_DETAIL_ALL_PERMS)],
    ):
        rc = cli_token._cmd_audit(_audit_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001

    assert rc == 0
    out = capsys.readouterr().out
    for use_case in cli_token.REQUIRED_SCOPES:
        assert use_case in out
    assert "MISSING" not in out


def test_audit_missing_scopes_exits_failure(capsys: pytest.CaptureFixture[str]) -> None:
    with patch(
        "urllib.request.urlopen",
        side_effect=[_resp(_VERIFY_OK), _resp(_DETAIL_PARTIAL_PERMS)],
    ):
        rc = cli_token._cmd_audit(_audit_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001

    assert rc == 1
    out = capsys.readouterr().out
    assert "MISSING: Zone Settings Write" in out
    assert "MISSING: Analytics Read" in out


def test_audit_json_emits_one_line_per_use_case(capsys: pytest.CaptureFixture[str]) -> None:
    with patch(
        "urllib.request.urlopen",
        side_effect=[_resp(_VERIFY_OK), _resp(_DETAIL_ALL_PERMS)],
    ):
        rc = cli_token._cmd_audit(_audit_namespace(json=True))  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001

    assert rc == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == len(cli_token.REQUIRED_SCOPES)
    parsed = [json.loads(line) for line in lines]
    use_cases = {row["use_case"] for row in parsed}
    assert use_cases == set(cli_token.REQUIRED_SCOPES.keys())


def test_audit_no_token_available_exits_usage_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("CLOUDFLARE_API_TOKEN", raising=False)
    args = _audit_namespace(token=None, store="process-env")

    with patch("urllib.request.urlopen") as mock_open:
        rc = cli_token._cmd_audit(args)  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001

    assert rc == 2
    mock_open.assert_not_called()


def test_audit_verify_401_exits_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    http_error = urllib.error.HTTPError(
        url="https://api.cloudflare.com/client/v4/user/tokens/verify",
        code=401,
        msg="Unauthorized",
        hdrs={},  # type: ignore[arg-type]
        fp=None,
    )
    with patch("urllib.request.urlopen", side_effect=http_error):
        rc = cli_token._cmd_audit(_audit_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001

    assert rc == 2


# ── lazy keyring import ──────────────────────────────────────────────────────

def test_import_cli_token_succeeds_without_keyring(monkeypatch: pytest.MonkeyPatch) -> None:
    """Importing this module must never require `keyring` to be installed."""
    monkeypatch.setitem(sys.modules, "keyring", None)
    monkeypatch.delitem(sys.modules, "cloudflare_toolkit.cli.token", raising=False)
    import cloudflare_toolkit.cli.token  # pyright: ignore[reportUnusedImport]  # noqa: F401


def test_no_top_level_keyring_import() -> None:
    """`import keyring` must appear indented (inside a function), never at column 0."""
    src_path = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "cloudflare_toolkit"
        / "cli"
        / "token.py"
    )
    text = src_path.read_text(encoding="utf-8")
    for line in text.splitlines():
        if line.startswith("import keyring") or line.startswith("from keyring"):
            pytest.fail(f"top-level keyring import found: {line!r}")


# ── help text ────────────────────────────────────────────────────────────────

def test_help_texts_are_genuinely_distinct(capsys: pytest.CaptureFixture[str]) -> None:
    texts: dict[str, str] = {}
    for verb in ("store", "verify", "audit", "preflight"):
        with pytest.raises(SystemExit):
            main(["token", verb, "--help"])
        texts[verb] = capsys.readouterr().out
    # Every pair of sibling verbs must differ in substance, not just verb name.
    verbs = list(texts)
    for i, a in enumerate(verbs):
        for b in verbs[i + 1 :]:
            assert texts[a] != texts[b]
            assert "WHAT/WHEN" in texts[a]
            assert "examples:" in texts[a]
