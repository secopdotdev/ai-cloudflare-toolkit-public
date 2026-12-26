"""Tests for `cft hsts apply` -- cli/hsts.py.

Follows the mocking pattern in `tests/test_cli_dns.py`
(`patch("urllib.request.urlopen")` with `MagicMock` context-manager responses,
`capsys` for stdout/stderr capture). Calls `cli.hsts._cmd_apply` directly via a
constructed `argparse.Namespace`, and `cli.main(...)` for the 403 case, where
the exit-code translation only happens at `main()`'s top-level exception
boundary.
"""

from __future__ import annotations

import argparse
import io
import json
import urllib.error
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from cloudflare_toolkit.cli import hsts as cli_hsts
from cloudflare_toolkit.cli import main

# ── helpers ────────────────────────────────────────────────────────────────────


def _resp(payload: dict[str, Any]) -> MagicMock:
    """Build a context-manager-compatible urlopen mock response."""
    m = MagicMock()
    m.__enter__.return_value = m
    m.read.return_value = json.dumps(payload).encode()
    return m


_ZONE_OK: dict[str, Any] = {"success": True, "result": [{"id": "zone123"}]}

_HSTS_AT_TARGET: dict[str, Any] = {
    "success": True,
    "result": {
        "value": {
            "strict_transport_security": {
                "enabled": True,
                "max_age": 15552000,
                "include_subdomains": True,
                "nosniff": True,
                "preload": False,
            }
        }
    },
}

_HSTS_NOT_AT_TARGET: dict[str, Any] = {
    "success": True,
    "result": {
        "value": {
            "strict_transport_security": {
                "enabled": True,
                "max_age": 300,
                "include_subdomains": False,
                "preload": False,
            }
        }
    },
}

_HSTS_PATCH_OK: dict[str, Any] = {
    "success": True,
    "result": {
        "value": {
            "strict_transport_security": {
                "enabled": True,
                "max_age": 15552000,
                "include_subdomains": True,
                "nosniff": True,
                "preload": False,
            }
        }
    },
}


def _apply_namespace(**overrides: Any) -> argparse.Namespace:  # noqa: ANN401
    """Build the Namespace `_cmd_apply` expects, with sane test defaults."""
    defaults: dict[str, Any] = {
        "fqdn": "example.com",
        "token": "fake-token",  # noqa: S106
        "token_stdin": False,
        "store": "auto",
        "env_path": None,
        "dry_run": False,
        "yes": True,
        "allow_downgrade": False,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


# ── already at target ────────────────────────────────────────────────────────────


def test_hsts_apply_already_at_target_issues_no_patch(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with patch(
        "urllib.request.urlopen", side_effect=[_resp(_ZONE_OK), _resp(_HSTS_AT_TARGET)]
    ) as mock_open:
        rc = cli_hsts._cmd_apply(_apply_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 0
    assert mock_open.call_count == 2  # zone lookup + GET only, no PATCH
    out = capsys.readouterr().out
    assert "already at target" in out


# ── not at target -> PATCH issued ────────────────────────────────────────────────


def test_hsts_apply_not_at_target_patches_and_updates(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with patch(
        "urllib.request.urlopen",
        side_effect=[_resp(_ZONE_OK), _resp(_HSTS_NOT_AT_TARGET), _resp(_HSTS_PATCH_OK)],
    ) as mock_open:
        rc = cli_hsts._cmd_apply(_apply_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 0
    assert mock_open.call_count == 3  # zone lookup + GET + PATCH
    out = capsys.readouterr().out
    assert "HSTS updated" in out


# ── 403 on GET -> exit 1, existing guidance preserved ────────────────────────────


def test_hsts_apply_403_exits_failure_with_existing_guidance(
    capsys: pytest.CaptureFixture[str],
) -> None:
    http_error = urllib.error.HTTPError(
        url="https://api.cloudflare.com/client/v4/zones/zone123/settings/security_header",
        code=403,
        msg="Forbidden",
        hdrs={},  # type: ignore[arg-type]
        fp=io.BytesIO(b'{"success": false, "errors": []}'),
    )
    with patch(
        "urllib.request.urlopen", side_effect=[_resp(_ZONE_OK), http_error]
    ):
        rc = main(["hsts", "apply", "--fqdn", "example.com", "--token", "fake-token"])  # noqa: S106
    assert rc == 1
    stderr = capsys.readouterr().err
    assert "missing Zone.Zone Settings:Edit permission" in stderr


# ── no token available ────────────────────────────────────────────────────────────


def test_hsts_apply_no_token_available_exits_usage_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("CLOUDFLARE_API_TOKEN", raising=False)
    args = _apply_namespace(token=None, store="process-env")
    with patch("urllib.request.urlopen") as mock_open:
        rc = cli_hsts._cmd_apply(args)  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 2
    mock_open.assert_not_called()
    assert "no token available" in capsys.readouterr().err


# ── end-to-end dispatch through main() ────────────────────────────────────────────


def test_main_dispatches_hsts_apply_end_to_end(capsys: pytest.CaptureFixture[str]) -> None:
    with patch(
        "urllib.request.urlopen", side_effect=[_resp(_ZONE_OK), _resp(_HSTS_AT_TARGET)]
    ):
        rc = main(["hsts", "apply", "--fqdn", "example.com", "--token", "fake-token"])  # noqa: S106
    assert rc == 0
    assert "already at target" in capsys.readouterr().out


# ── CLOUDFLARE_ZONE_MANAGE_HSTS=false: apply honours the opt-out ────────────────────────────

_KEY = "CLOUDFLARE_ZONE_MANAGE_HSTS"


@pytest.mark.parametrize("value", ["false", "FALSE", " False "])
def test_hsts_apply_opt_out_does_nothing_and_reports_skipped(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], value: str
) -> None:
    monkeypatch.setenv(_KEY, value)
    with patch("urllib.request.urlopen") as mock_open:
        rc = cli_hsts._cmd_apply(_apply_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 0
    mock_open.assert_not_called()  # no zone lookup, no GET, no PATCH
    out = capsys.readouterr().out
    assert f"SKIPPED by operator opt-out: HSTS (security_header) ({_KEY}=false)" in out
    assert "HSTS updated" not in out and "already at target" not in out


def test_apply_hsts_opt_out_through_an_explicit_env_returns_false_without_a_call() -> None:
    from cloudflare_toolkit.hsts import apply_hsts

    with patch("urllib.request.urlopen") as mock_open:
        assert apply_hsts("fake-token", "example.com", {_KEY: "false"}) is False  # noqa: S106
    mock_open.assert_not_called()


@pytest.mark.parametrize("value", [None, "", "true", "TRUE", "no", "0", "falsey"])
def test_hsts_apply_default_behaviour_is_unchanged_unless_the_literal_false(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], value: str | None
) -> None:
    if value is None:
        monkeypatch.delenv(_KEY, raising=False)
    else:
        monkeypatch.setenv(_KEY, value)
    with patch(
        "urllib.request.urlopen",
        side_effect=[_resp(_ZONE_OK), _resp(_HSTS_NOT_AT_TARGET), _resp(_HSTS_PATCH_OK)],
    ) as mock_open:
        rc = cli_hsts._cmd_apply(_apply_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 0 and mock_open.call_count == 3  # zone lookup + GET + PATCH
    out = capsys.readouterr().out
    assert "HSTS updated" in out and "SKIPPED" not in out


# ── wrongly typed answers are refused ──────────────────────────────────────────


def _answer(sts: object) -> dict[str, Any]:
    return {"success": True, "result": {"value": {"strict_transport_security": sts}}}


@pytest.mark.parametrize(
    "answer",
    [
        {"success": True},
        {"success": True, "result": ["x"]},
        {"success": True, "result": "x"},
        {"success": True, "result": {"value": "x"}},
        {"success": True, "result": {"value": ["x"]}},
        _answer("x"),
        _answer(["x"]),
        _answer({}),
        _answer({"enabled": True}),
        _answer({"enabled": True, "max_age": None}),
        _answer({"enabled": True, "max_age": ""}),
        _answer({"enabled": True, "max_age": "300"}),
        _answer({"enabled": True, "max_age": [300]}),
        _answer({"enabled": True, "max_age": 300.0}),
        _answer({"enabled": True, "max_age": True}),
    ],
)
def test_hsts_apply_wrongly_typed_policy_is_refused(
    answer: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    with patch(
        "urllib.request.urlopen",
        side_effect=[_resp(_ZONE_OK), _resp(answer), _resp(_HSTS_PATCH_OK)],
    ) as mock_open:
        rc = main(["hsts", "apply", "--fqdn", "example.com", "--token", "fake-token", "--yes"])
    assert rc == 1
    assert mock_open.call_count == 2  # zone lookup + GET only, no PATCH
    assert "CF HSTS read failed" in capsys.readouterr().err
