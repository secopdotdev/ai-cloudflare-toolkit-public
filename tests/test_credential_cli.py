"""Credential-store behaviour as the command line sees it, on Linux, with fakes only."""
from __future__ import annotations

import io
import os
import re
import shlex
import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from cloudflare_toolkit import broker
from cloudflare_toolkit.cli import main
from cloudflare_toolkit.cred_store import EnvStore
from cloudflare_toolkit.origin_tls import DEFAULT_TOKEN_KEYS

REPO = Path(__file__).resolve().parents[1]
_SECRET = "fake-secret-token-value"  # noqa: S105
_ENV_KEYS = ("CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ZONE_ID")


@pytest.fixture(autouse=True)
def clean_linux_host(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for key in _ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr("cloudflare_toolkit.cred_store.platform.system", lambda: "Linux")
    monkeypatch.chdir(tmp_path)


def _feed_stdin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(_SECRET + "\n"))


# ── a store that cannot persist must not report success ──────────────────────

@pytest.mark.parametrize("extra", [[], ["--store", "process-env"]], ids=["auto", "process-env"])
def test_token_store_fails_when_nothing_persists(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], extra: list[str]
) -> None:
    _feed_stdin(monkeypatch)

    rc = main(["token", "store", "--token-stdin", "--zone-id", "z", *extra])

    captured = capsys.readouterr()
    assert rc == 2
    assert "stored in credential store" not in captured.out
    assert "--env-path" in captured.err
    assert _SECRET not in captured.out + captured.err
    assert "CLOUDFLARE_API_TOKEN" not in os.environ


@pytest.mark.parametrize("extra", [[], ["--store", "process-env"]], ids=["auto", "process-env"])
def test_token_store_dry_run_refuses_like_a_real_run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], extra: list[str]
) -> None:
    argv = ["token", "store", "--token-stdin", "--zone-id", "z", *extra]
    _feed_stdin(monkeypatch)
    real = (main(argv), capsys.readouterr().err)
    _feed_stdin(monkeypatch)

    rc = main([*argv, "--dry-run"])

    captured = capsys.readouterr()
    assert (rc, captured.err) == real
    assert "would store" not in captured.out


def test_broker_store_fails_when_nothing_persists(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _feed_stdin(monkeypatch)

    rc = broker.main(["--token-stdin", "--zone-id", "z"])

    captured = capsys.readouterr()
    assert rc == 1
    assert "stored in credential store" not in captured.out
    assert "--env-path" in captured.err
    assert "CLOUDFLARE_API_TOKEN" not in os.environ


def test_broker_reports_a_refused_value_without_a_traceback(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = broker.main(["--env-path", ".env", "--token", _SECRET, "--zone-id", "z\nX=1"])

    captured = capsys.readouterr()
    assert rc == 1
    assert "newline" in captured.err
    assert _SECRET not in captured.out + captured.err


# ── the real store error reaches the operator ───────────────────────────────

@pytest.mark.parametrize(
    ("store", "reason"),
    [("env", "env_path required"), ("keyring", "no secure headless backend")],
)
def test_store_error_is_printed(
    capsys: pytest.CaptureFixture[str], store: str, reason: str
) -> None:
    rc = main(["token", "verify", "--store", store])

    assert rc == 2
    assert reason in capsys.readouterr().err


@pytest.mark.parametrize("bad", ["fake token", "fake-token\n", "fake-t\u00f6ken"])
@pytest.mark.parametrize("run", ["cft", "broker"])
def test_bad_token_value_is_named_and_never_sent(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    run: str,
    bad: str,
) -> None:
    """urllib rejects such a header with a message that quotes the whole token."""
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", bad)

    with patch("urllib.request.urlopen") as urlopen:
        rc = main(["token", "verify"]) if run == "cft" else broker.main(["--verify"])

    captured = capsys.readouterr()
    assert rc == (2 if run == "cft" else 1)
    assert "CLOUDFLARE_API_TOKEN contains" in captured.err
    assert bad.strip() not in captured.out + captured.err
    urlopen.assert_not_called()


# ── pre-flight ──────────────────────────────────────────────────────────────

@pytest.fixture
def no_token_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in DEFAULT_TOKEN_KEYS:
        monkeypatch.delenv(name, raising=False)


def _rows(out: str) -> dict[str, str]:
    """``{first word: rest of the line}`` for every indented line of the report."""
    pairs = (line.split(None, 1) for line in out.splitlines() if line.startswith("  "))
    return {pair[0]: pair[1] for pair in pairs if len(pair) == 2}


@pytest.mark.usefixtures("no_token_variables")
def test_preflight_reports_each_backend_and_variable(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", _SECRET)

    with patch("urllib.request.urlopen") as urlopen:
        rc = main(["token", "preflight"])

    out = capsys.readouterr().out
    rows = _rows(out)
    assert rc == 0
    assert rows["env"].startswith("unusable") and "--env-path" in rows["env"]
    assert rows["process-env"].startswith("usable") and "cannot store" in rows["process-env"]
    assert rows["keyring"].startswith("unusable") and "Windows" in rows["keyring"]
    assert rows["CLOUDFLARE_API_TOKEN"] == "set"
    assert rows["CLOUDFLARE_ZONE_ID"] == "not set"
    assert "--store auto uses: process-env" in out
    assert _SECRET not in out
    urlopen.assert_not_called()


@pytest.mark.usefixtures("no_token_variables")
@pytest.mark.parametrize("key", DEFAULT_TOKEN_KEYS)
@pytest.mark.parametrize("source", ["process", "file"])
def test_preflight_checks_every_token_key_cft_tls_reads(
    key: str,
    source: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    argv = ["token", "preflight"]
    if source == "process":
        monkeypatch.setenv(key, f"{_SECRET}\n")
    else:
        env_path = tmp_path / ".env"
        env_path.write_text(f"{key}={_SECRET}\x01\n", encoding="utf-8")
        argv += ["--env-path", str(env_path)]

    assert main(argv) == 1
    out = capsys.readouterr().out
    assert f"BAD: {key}" in out
    assert _rows(out)[key] == ("set" if source == "process" else "not set")
    assert _SECRET not in out


@pytest.mark.usefixtures("no_token_variables")
def test_preflight_reports_a_usable_env_file_without_creating_it(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    with patch("urllib.request.urlopen") as urlopen:
        rc = main(["token", "preflight", "--env-path", str(tmp_path / ".env")])

    out = capsys.readouterr().out
    assert rc == 0
    assert _rows(out)["env"].startswith("usable")
    assert "--store auto uses: env" in out
    assert not (tmp_path / ".env").exists()
    urlopen.assert_not_called()


@pytest.mark.usefixtures("no_token_variables")
def test_preflight_fails_on_a_bad_value(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "fake token")

    rc = main(["token", "preflight"])

    out = capsys.readouterr().out
    assert rc == 1
    assert "CLOUDFLARE_API_TOKEN contains" in out
    assert "fake token" not in out


def test_readme_linux_flow_works(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """Run the README's Linux section as written: its .env file, then each `cft` command."""
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    section = readme.split("### Linux (.env file)", 1)[1].split("\n## ", 1)[0]
    blocks = re.findall(r"```bash\n(.*?)```", section, re.DOTALL)
    (tmp_path / ".env").write_text(blocks[0], encoding="utf-8")
    commands = [
        line
        for block in blocks[1:]
        for line in block.splitlines()
        if line.startswith("cft ")
    ]
    assert {command.split()[2] for command in commands} == {"verify", "preflight", "store"}
    answer = b'{"success": true, "result": {"status": "active"}}'

    def reply(*_a: object, **_k: object) -> io.BytesIO:
        return io.BytesIO(answer)

    with patch("urllib.request.urlopen", side_effect=reply) as sent:
        for command in commands:
            _feed_stdin(monkeypatch)
            argv = shlex.split(command, comments=True)[1:]
            assert main(argv) == 0, f"{command}: {capsys.readouterr().err}"

    assert sent.called
    assert f"CLOUDFLARE_API_TOKEN={_SECRET}" in (tmp_path / ".env").read_text(encoding="utf-8")


# ── nothing is written unless token and zone id are both usable ─────────────

def _store_runner(run: str) -> Any:  # noqa: ANN401 -- one of two entry points
    def cft_store(argv: list[str]) -> int:
        return main(["token", "store", *argv])

    return cft_store if run == "cft" else broker.main


@pytest.mark.parametrize("dry_run", [False, True], ids=["real", "dry-run"])
@pytest.mark.parametrize(
    ("token", "zone", "named"),
    [
        ("fake token", "z", "token"),
        (_SECRET + "\r", "z", "token"),
        (_SECRET, "z\nX=1", "zone"),
        (_SECRET, "z z", "zone"),
    ],
    ids=["token-space", "token-cr", "zone-newline", "zone-space"],
)
@pytest.mark.parametrize("run", ["cft", "broker"])
def test_unusable_value_is_refused_before_anything_is_written(
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    run: str,
    token: str,
    zone: str,
    named: str,
    dry_run: bool,
) -> None:
    argv = ["--env-path", ".env", "--token", token, "--zone-id", zone]

    rc = _store_runner(run)([*argv, "--dry-run"] if dry_run else argv)

    captured = capsys.readouterr()
    assert rc != 0
    assert "contains whitespace" in captured.err
    assert ("--zone-id contains" in captured.err) == (named == "zone")
    assert token.strip() not in captured.out + captured.err
    assert not (tmp_path / ".env").exists()


def test_token_store_refuses_an_empty_zone_id(tmp_path: Path) -> None:
    rc = main(["token", "store", "--env-path", ".env", "--token", _SECRET, "--zone-id", ""])

    assert rc == 2
    assert not (tmp_path / ".env").exists()


@pytest.mark.usefixtures("no_token_variables")
def test_preflight_fails_on_an_unusable_token_in_the_env_file(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("CLOUDFLARE_API_TOKEN=fake token\n", encoding="utf-8")

    rc = main(["token", "preflight", "--env-path", str(env_file)])

    out = capsys.readouterr().out
    assert rc == 1
    assert "BAD: CLOUDFLARE_API_TOKEN in --env-path contains" in out
    assert "fake token" not in out


# ── refusals and store errors are messages, not tracebacks ──────────────────

def test_broker_reports_a_write_refusal(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    refusal = MagicMock(side_effect=RuntimeError("403 forbidden: policy denies this write"))
    monkeypatch.setattr(EnvStore, "store", refusal)

    rc = broker.main(["--env-path", ".env", "--token", _SECRET, "--zone-id", "z"])

    captured = capsys.readouterr()
    assert rc == 1
    assert "403 forbidden" in captured.err
    assert "stored in credential store" not in captured.out
    assert _SECRET not in captured.out + captured.err


@pytest.mark.parametrize("extra", [[], ["--store", "process-env"]], ids=["auto", "process-env"])
def test_broker_dry_run_refuses_like_a_real_run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], extra: list[str]
) -> None:
    argv = ["--token-stdin", "--zone-id", "z", *extra]
    _feed_stdin(monkeypatch)
    real = (broker.main(argv), capsys.readouterr().err)
    _feed_stdin(monkeypatch)

    rc = broker.main([*argv, "--dry-run"])

    captured = capsys.readouterr()
    assert (rc, captured.err) == real
    assert "would store" not in captured.out


@pytest.mark.parametrize("verb", [["firewall", "digest"], ["posture", "report"]], ids=" ".join)
@pytest.mark.parametrize(
    ("store", "reason"),
    [("env", "env_path required"), ("keyring", "no secure headless backend")],
)
def test_report_verbs_show_the_real_store_error(
    capsys: pytest.CaptureFixture[str], verb: list[str], store: str, reason: str
) -> None:
    try:
        code = main([*verb, "--fqdn", "example.test", "--store", store])
    except SystemExit as stopped:
        code = stopped.code

    assert code
    assert reason in capsys.readouterr().err


def test_broker_dry_run_verify_reads_the_stored_token(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    env = tmp_path / "creds.env"
    env.write_text(f"CLOUDFLARE_API_TOKEN={_SECRET}\n")

    rc = broker.main(["--verify", "--dry-run", "--store", "env", "--env-path", str(env)])

    captured = capsys.readouterr()
    assert rc == 0
    assert "would verify" in captured.out
    assert _SECRET not in captured.out + captured.err
