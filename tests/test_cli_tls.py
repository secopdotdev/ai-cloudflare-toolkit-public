"""Tests for `cft tls status` / `cft tls provision` -- cli/tls.py.

Follows the mocking pattern in `tests/test_cli_dns.py`
(`patch("urllib.request.urlopen")` with `MagicMock` context-manager responses,
`capsys` for stdout/stderr capture). Calls `cli.tls._cmd_status`/`_cmd_provision`
directly via a constructed `argparse.Namespace`, and `cli.main(...)` for the
argparse-required-flags case (exit 2 happens inside argparse itself, before
any `_cmd_*` function runs).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from cloudflare_toolkit.cli import main
from cloudflare_toolkit.cli import tls as cli_tls

# ── helpers ────────────────────────────────────────────────────────────────────

def _resp(payload: dict[str, Any]) -> MagicMock:
    """Build a context-manager-compatible urlopen mock response."""
    m = MagicMock()
    m.__enter__.return_value = m
    m.read.return_value = json.dumps(payload).encode()
    return m


_ZONE_OK: dict[str, Any] = {"success": True, "result": [{"id": "zone123"}]}

_CERTS_OK: dict[str, Any] = {
    "success": True,
    "result": [{"id": "cert-1", "certificate": "PEM1"}, {"id": "cert-2", "certificate": "PEM2"}],
}

_SETTINGS_ENABLED: dict[str, Any] = {"success": True, "result": {"enabled": True}}


def _status_namespace(**overrides: Any) -> argparse.Namespace:  # noqa: ANN401
    defaults: dict[str, Any] = {
        "fqdn": "example.com",
        "hostname": None,
        "expected_zone": None,
        "cert_file": None,
        "token": "fake-token",  # noqa: S106
        "token_stdin": False,
        "store": "auto",
        "env_path": None,
        "dry_run": False,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


def _provision_namespace(cert_file: str, key_file: str, **overrides: Any) -> argparse.Namespace:  # noqa: ANN401
    defaults: dict[str, Any] = {
        "fqdn": "example.com",
        "cert_file": cert_file,
        "key_file": key_file,
        "enable": False,
        "token": "fake-token",  # noqa: S106
        "token_stdin": False,
        "store": "auto",
        "env_path": None,
        "dry_run": False,
        "yes": True,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


# ── status ────────────────────────────────────────────────────────────────────────

def test_tls_status_prints_expected_json_shape(capsys: pytest.CaptureFixture[str]) -> None:
    with patch(
        "urllib.request.urlopen",
        side_effect=[_resp(_ZONE_OK), _resp(_CERTS_OK), _resp(_SETTINGS_ENABLED)],
    ):
        rc = cli_tls._cmd_status(_status_namespace())  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 0
    out = capsys.readouterr().out.strip()
    parsed = json.loads(out)
    assert parsed == {
        "zone_id": "zone123",
        "cert_ids": ["cert-1", "cert-2"],
        "aop_enabled": True,
    }


def test_tls_status_no_token_available_exits_usage_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("CLOUDFLARE_API_TOKEN", raising=False)
    args = _status_namespace(token=None, store="process-env")
    with patch("urllib.request.urlopen") as mock_open:
        rc = cli_tls._cmd_status(args)  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 2
    mock_open.assert_not_called()
    assert "no token available" in capsys.readouterr().err


# ── provision ────────────────────────────────────────────────────────────────────

def test_tls_provision_default_enable_false_calls_ensure_with_enable_false(
    tmp_path: Path,
) -> None:
    cert = tmp_path / "c.pem"
    cert.write_text("-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n")
    key = tmp_path / "k.pem"
    key.write_text("-----BEGIN PRIVATE KEY-----\nY\n-----END PRIVATE KEY-----\n")

    result = {"zone_id": "zone123", "cert_id": "cert-9", "uploaded": True, "enabled": False}
    with patch.object(
        cli_tls, "ensure_origin_pull", return_value=result
    ) as mock_ensure:
        rc = cli_tls._cmd_provision(  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
            _provision_namespace(str(cert), str(key))
        )
    assert rc == 0
    mock_ensure.assert_called_once()
    assert mock_ensure.call_args.kwargs["enable"] is False


def test_tls_provision_enable_flag_calls_ensure_with_enable_true(tmp_path: Path) -> None:
    cert = tmp_path / "c.pem"
    cert.write_text("-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n")
    key = tmp_path / "k.pem"
    key.write_text("-----BEGIN PRIVATE KEY-----\nY\n-----END PRIVATE KEY-----\n")

    result = {"zone_id": "zone123", "cert_id": "cert-9", "uploaded": True, "enabled": True}
    with patch.object(
        cli_tls, "ensure_origin_pull", return_value=result
    ) as mock_ensure:
        rc = cli_tls._cmd_provision(  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
            _provision_namespace(str(cert), str(key), enable=True)
        )
    assert rc == 0
    mock_ensure.assert_called_once()
    assert mock_ensure.call_args.kwargs["enable"] is True


def test_tls_provision_prints_result_json(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    cert = tmp_path / "c.pem"
    cert.write_text("-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n")
    key = tmp_path / "k.pem"
    key.write_text("-----BEGIN PRIVATE KEY-----\nY\n-----END PRIVATE KEY-----\n")

    result = {"zone_id": "zone123", "cert_id": "cert-9", "uploaded": True, "enabled": False}
    with patch.object(cli_tls, "ensure_origin_pull", return_value=result):
        rc = cli_tls._cmd_provision(  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
            _provision_namespace(str(cert), str(key))
        )
    assert rc == 0
    out = capsys.readouterr().out.strip()
    assert json.loads(out) == result


def test_tls_provision_missing_cert_and_key_exits_usage_error() -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["tls", "provision", "--fqdn", "example.com"])
    assert exc_info.value.code == 2


def test_tls_provision_no_token_available_exits_usage_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    monkeypatch.delenv("CLOUDFLARE_API_TOKEN", raising=False)
    cert = tmp_path / "c.pem"
    cert.write_text("PEM")
    key = tmp_path / "k.pem"
    key.write_text("KEY")
    args = _provision_namespace(str(cert), str(key), token=None, store="process-env")
    rc = cli_tls._cmd_provision(args)  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001
    assert rc == 2
    assert "no token available" in capsys.readouterr().err


# ── end-to-end dispatch through main() ────────────────────────────────────────────

def test_main_dispatches_tls_status_end_to_end(capsys: pytest.CaptureFixture[str]) -> None:
    with patch(
        "urllib.request.urlopen",
        side_effect=[_resp(_ZONE_OK), _resp(_CERTS_OK), _resp(_SETTINGS_ENABLED)],
    ):
        rc = main(["tls", "status", "--fqdn", "example.com", "--token", "fake-token"])  # noqa: S106
    assert rc == 0
    parsed = json.loads(capsys.readouterr().out.strip())
    assert parsed["aop_enabled"] is True


# ── per-hostname verbs: plan / apply / status --hostname ───────────────────────────
# These wrap cloudflare_toolkit.origin_tls.run_plan_apply / run_hostname_status; the tests
# assert delegation (arguments + exit code pass through), not a second implementation.

_ARGV_BASE = [
    "--fqdn", "example.com", "--expected-zone", "example.com",
    "--hostname", "a.example.com", "--hostname", "b.example.com", "--token", "fake-token",
]


def test_tls_plan_delegates_to_run_plan_apply(tmp_path: Path) -> None:
    cert = tmp_path / "c.pem"
    cert.write_text("PEM")
    with patch.object(cli_tls, "run_plan_apply", return_value=0) as run:
        rc = main(["tls", "plan", "--cert-file", str(cert), *_ARGV_BASE])
    assert rc == 0
    kw = run.call_args.kwargs
    assert run.call_args.args == ("fake-token",)
    assert kw["apply"] is False
    assert kw["fqdn"] == "example.com"
    assert kw["raw_hostnames"] == ["a.example.com", "b.example.com"]
    assert kw["expected_zone"] == "example.com"
    assert kw["cert_file"] == str(cert)


def test_tls_apply_delegates_and_passes_exit_code_through(tmp_path: Path) -> None:
    cert = tmp_path / "c.pem"
    cert.write_text("PEM")
    key = tmp_path / "k.pem"
    key.write_text("KEY")
    with patch.object(cli_tls, "run_plan_apply", return_value=3) as run:
        rc = main(
            [
                "tls", "apply", "--cert-file", str(cert), "--key-file", str(key),
                "--plan-sha256", "abc", "--approval-env-key", "MY_KEY", *_ARGV_BASE,
            ]
        )
    assert rc == 3  # EXIT_PENDING passes through untouched
    kw = run.call_args.kwargs
    assert kw["apply"] is True
    assert kw["plan_sha256"] == "abc"
    assert kw["approval_env_key"] == "MY_KEY"
    assert kw["key_file"] == str(key)
    assert kw["dry_run"] is False


def test_tls_apply_requires_key_file_and_hostname() -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["tls", "apply", "--fqdn", "example.com", "--cert-file", "c", "--expected-zone", "z"])
    assert exc_info.value.code == 2


def test_tls_plan_requires_expected_zone() -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["tls", "plan", "--fqdn", "example.com", "--cert-file", "c", "--hostname", "h"])
    assert exc_info.value.code == 2


def test_tls_plan_no_token_exits_usage_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("CLOUDFLARE_API_TOKEN", raising=False)
    rc = main(
        [
            "tls", "plan", "--store", "process-env", "--fqdn", "example.com",
            "--cert-file", "c", "--hostname", "h", "--expected-zone", "example.com",
        ]
    )
    assert rc == 2
    assert "no token available" in capsys.readouterr().err


def test_tls_status_with_hostname_delegates_to_hostname_status() -> None:
    with patch.object(cli_tls, "run_hostname_status", return_value=0) as run, \
         patch.object(cli_tls, "list_client_certs") as zone_level:
        rc = main(
            ["tls", "status", "--fqdn", "example.com", "--hostname", "a.example.com",
             "--expected-zone", "example.com", "--token", "fake-token"]
        )
    assert rc == 0
    zone_level.assert_not_called()
    assert run.call_args.kwargs["raw_hostnames"] == ["a.example.com"]
    assert run.call_args.kwargs["expected_zone"] == "example.com"


def test_tls_status_without_hostname_stays_zone_level(capsys: pytest.CaptureFixture[str]) -> None:
    with patch.object(cli_tls, "run_hostname_status") as run, patch(
        "urllib.request.urlopen",
        side_effect=[_resp(_ZONE_OK), _resp(_CERTS_OK), _resp(_SETTINGS_ENABLED)],
    ):
        rc = main(["tls", "status", "--fqdn", "example.com", "--token", "fake-token"])
    assert rc == 0
    run.assert_not_called()
    assert json.loads(capsys.readouterr().out)["aop_enabled"] is True


def test_tls_plan_end_to_end_makes_only_get_requests(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Real run_plan_apply through the CLI with HTTP faked: plan is GET-only and prints digest."""
    cert = tmp_path / "c.pem"
    cert.write_text("NEW-PEM")
    methods: list[str] = []

    def _fake_get(_t: str, path: str) -> dict[str, Any]:
        methods.append("GET " + path)
        if path == "/zones/z1":
            return {"result": {"name": "example.com"}}
        if path.endswith("/certificates"):
            return {"success": True, "result": []}
        if path.endswith("/origin_tls_client_auth/settings"):
            return {"success": True, "result": {"enabled": False}}
        return {"success": True, "result": {}}

    with patch("cloudflare_toolkit.origin_tls.resolve_zone_id", return_value="z1"), \
         patch("cloudflare_toolkit.origin_tls.api_get", side_effect=_fake_get), \
         patch("cloudflare_toolkit.origin_tls.api_post") as post, \
         patch("cloudflare_toolkit.origin_tls.api_put") as put, \
         patch("cloudflare_toolkit.origin_tls.api_delete") as delete:
        rc = main(["tls", "plan", "--cert-file", str(cert), *_ARGV_BASE])
    assert rc == 0
    post.assert_not_called()
    put.assert_not_called()
    delete.assert_not_called()
    out = json.loads(capsys.readouterr().out)
    assert len(out["plan_sha256"]) == 64
    assert out["plan"]["uploads"] == ["example.com origin pull"]


def test_tls_plan_foreign_cert_refusal_and_override_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """`cft tls plan` with a foreign cert on the zone: refusal text names the override key;
    with CLOUDFLARE_AOP_ALLOW_FOREIGN_CERTS=true the block is gone, the impact line is on
    stderr and the digest differs. GET-only throughout."""
    monkeypatch.delenv("CLOUDFLARE_AOP_ALLOW_FOREIGN_CERTS", raising=False)
    cert = tmp_path / "c.pem"
    cert.write_text("NEW-PEM")

    def _fake_get(_t: str, path: str) -> dict[str, Any]:
        if path == "/zones/z1":
            return {"result": {"name": "example.com"}}
        if path.endswith("/certificates"):
            return {"success": True, "result": [{"id": "f1", "certificate": "FOREIGN-PEM"}]}
        if path.endswith("/origin_tls_client_auth/settings"):
            return {"success": True, "result": {"enabled": False}}
        return {"success": True, "result": {}}

    def _run() -> tuple[dict[str, Any], str]:
        with patch("cloudflare_toolkit.origin_tls.resolve_zone_id", return_value="z1"), \
             patch("cloudflare_toolkit.origin_tls.api_get", side_effect=_fake_get), \
             patch("cloudflare_toolkit.origin_tls.cert_subject_cn", return_value="someone else"), \
             patch("cloudflare_toolkit.origin_tls.api_post") as post, \
             patch("cloudflare_toolkit.origin_tls.api_put") as put, \
             patch("cloudflare_toolkit.origin_tls.api_delete") as delete:
            assert main(["tls", "plan", "--cert-file", str(cert), *_ARGV_BASE]) == 0
        post.assert_not_called()
        put.assert_not_called()
        delete.assert_not_called()
        cap = capsys.readouterr()
        return json.loads(cap.out), cap.err

    off, off_err = _run()
    assert "f1 (CN: someone else)" in off["plan"]["apply_blocked"]
    assert "CLOUDFLARE_AOP_ALLOW_FOREIGN_CERTS" in off["plan"]["apply_blocked"]
    assert "ZONE-WIDE IMPACT" not in off_err
    monkeypatch.setenv("CLOUDFLARE_AOP_ALLOW_FOREIGN_CERTS", "true")
    on, on_err = _run()
    assert on["plan"]["apply_blocked"] is None
    assert on["plan_sha256"] != off["plan_sha256"]
    impact = "ZONE-WIDE IMPACT: foreign origin-pull certificate(s) f1 (CN: someone else)"
    assert on_err.count(impact) == 1


@pytest.mark.parametrize("dry_run", [False, True])
def test_tls_disable_turns_origin_pull_off(
    dry_run: bool, capsys: pytest.CaptureFixture[str]
) -> None:
    """One PUT of `enabled: false`; --dry-run only reads."""
    state = {"success": True, "result": {"enabled": dry_run}}
    argv = ["tls", "disable", "--fqdn", "example.com", "--token", "fake-token"]
    with patch("urllib.request.urlopen", side_effect=[_resp(_ZONE_OK), _resp(state)]) as urlopen:
        assert main([*argv, "--dry-run" if dry_run else "--yes"]) == 0
    req = urlopen.call_args_list[1].args[0]
    assert req.full_url.endswith("/zones/zone123/origin_tls_client_auth/settings")
    out = json.loads(capsys.readouterr().out)
    if dry_run:
        assert req.get_method() == "GET"
        assert out == {"dry_run": True, "zone_id": "zone123", "zone": "example.com",
                       "aop_enabled": True, "would_set_aop_enabled": False}
    else:
        assert (req.get_method(), json.loads(req.data)) == ("PUT", {"enabled": False})
        assert out == {"zone_id": "zone123", "zone": "example.com", "aop_enabled": False}


def test_tls_disable_fails_when_cloudflare_rejects_it(capsys: pytest.CaptureFixture[str]) -> None:
    refused = {"success": False, "errors": [{"message": "nope"}]}
    with patch("urllib.request.urlopen", side_effect=[_resp(_ZONE_OK), _resp(refused)]):
        argv = ["tls", "disable", "--fqdn", "example.com", "--token", "fake-token", "--yes"]
        assert main(argv) == 1
    cap = capsys.readouterr()
    assert cap.out == ""
    assert "nope" in cap.err


@pytest.mark.parametrize("result", [{}, {"enabled": None}, None])
def test_tls_disable_needs_a_confirmed_off(
    result: dict[str, Any] | None, capsys: pytest.CaptureFixture[str]
) -> None:
    reply = {"success": True, "result": result}
    with patch("urllib.request.urlopen", side_effect=[_resp(_ZONE_OK), _resp(reply)]):
        argv = ["tls", "disable", "--fqdn", "example.com", "--token", "fake-token", "--yes"]
        assert main(argv) == 1
    cap = capsys.readouterr()
    assert cap.out == ""
    assert "enabled" in cap.err


def test_tls_verbs_use_the_token_key_order(tmp_path: Path) -> None:
    """cft tls resolves CLOUDFLARE_ORIGIN_TLS_RW_TOKEN, CF_ORIGIN_TLS_RW_TOKEN, then
    CLOUDFLARE_API_TOKEN."""
    cert = tmp_path / "c.pem"
    cert.write_text("PEM")
    argv_tail = ["--fqdn", "example.com", "--expected-zone", "example.com", "--hostname", "h",
                 "--cert-file", str(cert), "--store", "env"]
    for body, want in [
        ("CLOUDFLARE_ORIGIN_TLS_RW_TOKEN=primary\nCF_ORIGIN_TLS_RW_TOKEN=leg\n"
         "CLOUDFLARE_API_TOKEN=mono\n", "primary"),
        ("CF_ORIGIN_TLS_RW_TOKEN=leg\nCLOUDFLARE_API_TOKEN=mono\n", "leg"),
        ("CLOUDFLARE_ORIGIN_TLS_RW_TOKEN=\nCLOUDFLARE_API_TOKEN=mono\n", "mono"),
    ]:
        env = tmp_path / ".env"
        env.write_text(body)
        with patch.object(cli_tls, "run_plan_apply", return_value=0) as run:
            assert main(["tls", "plan", "--env-path", str(env), *argv_tail]) == 0
        assert run.call_args.args == (want,)
        with patch.object(cli_tls, "run_hostname_status", return_value=0) as run2:
            assert main(["tls", "status", "--env-path", str(env), *argv_tail]) == 0
        assert run2.call_args.args == (want,)
