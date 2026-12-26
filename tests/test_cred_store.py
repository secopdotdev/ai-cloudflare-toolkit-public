# ruff: noqa: S101  (assert is the pytest assertion idiom — S101 is a test-file false positive)
"""Tests for cloudflare_toolkit.cred_store — the backends and their selection."""
from __future__ import annotations

import logging
import os
import sys
import types
from pathlib import Path
from unittest.mock import patch

import pytest

from cloudflare_toolkit import broker, cred_store
from cloudflare_toolkit.cli import main

# ── ProcessEnvStore ──────────────────────────────────────────────────────────

def test_process_env_store_round_trip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MY_TEST_TOKEN", raising=False)
    store = cred_store.ProcessEnvStore()
    assert store.retrieve("MY_TEST_TOKEN") is None
    store.store("MY_TEST_TOKEN", "abc123")
    assert store.retrieve("MY_TEST_TOKEN") == "abc123"
    store.delete("MY_TEST_TOKEN")
    assert store.retrieve("MY_TEST_TOKEN") is None


# ── auto_select_store / make_store wiring ───────────────────────────────────

def test_auto_select_store_windows_uses_keyring() -> None:
    with patch("cloudflare_toolkit.cred_store.platform.system", return_value="Windows"):
        result = cred_store.auto_select_store("cloudflare")
    assert isinstance(result, cred_store.KeyringStore)


def test_an_unknown_store_name_is_refused() -> None:
    with pytest.raises(ValueError, match="unknown store name"):
        cred_store.make_store("no-such-store", service_name="cloudflare")


def test_auto_select_store_linux_no_config_returns_process_env() -> None:
    with patch("cloudflare_toolkit.cred_store.platform.system", return_value="Linux"):
        result = cred_store.auto_select_store("cloudflare")
        assert isinstance(result, cred_store.ProcessEnvStore)


def test_make_store_process_env_dispatches() -> None:
    result = cred_store.make_store("process-env", service_name="cloudflare")
    assert isinstance(result, cred_store.ProcessEnvStore)


# ── one contract across every backend ───────────────────────────────────────────

class _PasswordDeleteError(Exception):
    pass


def _fake_keyring() -> types.ModuleType:
    """Like the real one, deleting an absent password raises."""
    saved: dict[tuple[str, str], str] = {}

    def get_password(service: str, key: str) -> str | None:
        return saved.get((service, key))

    def set_password(service: str, key: str, value: str) -> None:
        saved[(service, key)] = value

    def delete_password(service: str, key: str) -> None:
        if saved.pop((service, key), None) is None:
            raise _PasswordDeleteError(key)

    module = types.ModuleType("keyring")
    module.get_password = get_password  # type: ignore[attr-defined]
    module.set_password = set_password  # type: ignore[attr-defined]
    module.delete_password = delete_password  # type: ignore[attr-defined]
    return module


@pytest.fixture(params=["env", "process-env", "keyring"])
def backend(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> cred_store.CredStore:
    name = str(request.param)
    if name == "env":
        return cred_store.EnvStore(tmp_path / ".env")
    if name == "process-env":
        for key in ("CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ZONE_ID"):
            monkeypatch.setenv(key, "")  # registers the restore before the test writes
            monkeypatch.delenv(key)
        return cred_store.ProcessEnvStore()
    monkeypatch.setattr("cloudflare_toolkit.cred_store.platform.system", lambda: "Windows")
    monkeypatch.setitem(sys.modules, "keyring", _fake_keyring())
    return cred_store.KeyringStore("cloudflare")


def test_backend_store_retrieve_delete_contract(backend: cred_store.CredStore) -> None:
    token, zone = "CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ZONE_ID"
    assert backend.retrieve(token) is None
    assert not backend.exists(token)
    backend.delete(token)  # absent: nothing to do, no error

    backend.store(token, "first")
    backend.store(zone, "zone-1")
    backend.store(token, r"second\with\backslash")
    assert backend.retrieve(token) == r"second\with\backslash"
    assert backend.exists(token)

    backend.delete(token)
    assert backend.retrieve(token) is None
    assert not backend.exists(token)
    assert backend.retrieve(zone) == "zone-1"
    backend.delete(token)  # twice: still no error


# ── EnvStore temp file ──────────────────────────────────────────────────────────

@pytest.mark.parametrize(
    ("failing", "error"),
    [("os.replace", PermissionError), ("os.fsync", OSError), ("os.replace", KeyboardInterrupt)],
    ids=["replace-locked", "fsync-fails", "interrupted"],
)
def test_env_store_removes_its_temp_file_when_the_write_fails(
    tmp_path: Path, failing: str, error: type[BaseException]
) -> None:
    env = tmp_path / ".env"
    env.write_text("MY_TOKEN=old\n", encoding="utf-8")
    store = cred_store.EnvStore(env)

    with patch(f"cloudflare_toolkit.cred_store.{failing}", side_effect=error("locked")):
        with patch("cloudflare_toolkit.cred_store.time.sleep"):
            with pytest.raises(error):
                store.store("MY_TOKEN", "new")

    assert [p.name for p in tmp_path.iterdir()] == [".env"]
    assert env.read_text(encoding="utf-8") == "MY_TOKEN=old\n"
    store.store("MY_TOKEN", "new")  # the next call recovers
    assert store.retrieve("MY_TOKEN") == "new"


def test_env_store_retries_a_briefly_locked_file(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    real_replace = os.replace
    calls: list[str] = []

    def locked_twice(src: str, dst: str) -> None:
        calls.append(src)
        if len(calls) < 3:
            raise PermissionError("locked")
        real_replace(src, dst)

    with patch("cloudflare_toolkit.cred_store.os.replace", side_effect=locked_twice):
        with patch("cloudflare_toolkit.cred_store.time.sleep"):
            cred_store.EnvStore(env).store("MY_TOKEN", "new")

    assert len(calls) == 3
    assert [p.name for p in tmp_path.iterdir()] == [".env"]
    assert cred_store.EnvStore(env).retrieve("MY_TOKEN") == "new"


# ── fallback logging ────────────────────────────────────────────────────────────

def _logged(caplog: pytest.LogCaptureFixture, level: int) -> str:
    return "\n".join(r.getMessage() for r in caplog.records if r.levelno == level)


def test_default_linux_fallback_is_logged_but_not_warned(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr("cloudflare_toolkit.cred_store.platform.system", lambda: "Linux")
    caplog.set_level(logging.DEBUG, logger="cloudflare_toolkit.cred_store")

    cred_store.auto_select_store("cloudflare")

    assert "no --env-path" in _logged(caplog, logging.INFO)
    assert not _logged(caplog, logging.WARNING)


# ── EnvStore.delete: clears the value, keeps the key line ───────────────────────

def test_env_store_delete_clears_the_value_and_keeps_the_key(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text("MY_TOKEN=secret\nOTHER=1\n", encoding="utf-8")
    store = cred_store.EnvStore(env)

    store.delete("MY_TOKEN")

    assert env.read_text(encoding="utf-8") == "MY_TOKEN=\nOTHER=1\n"
    assert store.retrieve("MY_TOKEN") is None
    assert not store.exists("MY_TOKEN")
    assert "does not remove" in (cred_store.EnvStore.delete.__doc__ or "")


@pytest.mark.parametrize("content", [None, "OTHER=1\n"], ids=["no-file", "other-keys"])
def test_env_store_delete_of_a_missing_key_writes_nothing(
    tmp_path: Path, content: str | None
) -> None:
    env = tmp_path / ".env"
    if content is not None:
        env.write_text(content, encoding="utf-8")

    cred_store.EnvStore(env).delete("MY_TOKEN")

    assert (env.read_text(encoding="utf-8") if env.exists() else None) == content


# ── EnvStore values ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("value", [r"abc\ndef", r"abc\qdef", r"a\1b", "trailing\\"])
def test_env_store_keeps_backslashes_on_overwrite(tmp_path: Path, value: str) -> None:
    store = cred_store.EnvStore(tmp_path / ".env")
    store.store("MY_TOKEN", "first")
    store.store("MY_TOKEN", value)
    assert store.retrieve("MY_TOKEN") == value
    assert (tmp_path / ".env").read_text(encoding="utf-8").splitlines()[-1] == f"MY_TOKEN={value}"


@pytest.mark.parametrize("value", ["sec\nret", "sec\rret", "secret\n"])
def test_env_store_refuses_newlines(tmp_path: Path, value: str) -> None:
    env = tmp_path / ".env"
    env.write_text("MY_TOKEN=old\nOTHER=1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="MY_TOKEN.*newline") as raised:
        cred_store.EnvStore(env).store("MY_TOKEN", value)
    assert "sec" not in str(raised.value)
    assert env.read_text(encoding="utf-8") == "MY_TOKEN=old\nOTHER=1\n"


# ── BOM .env ────────────────────────────────────────────────────────────────


def test_env_store_reads_and_replaces_the_first_line_of_a_bom_file(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_bytes(b"\xef\xbb\xbfMY_TOKEN=abc123\n")
    store = cred_store.EnvStore(env)
    assert store.retrieve("MY_TOKEN") == "abc123"
    store.store("MY_TOKEN", "def456")
    assert env.read_bytes() == b"MY_TOKEN=def456\n"


# ── Windows --env-path without the token names the way out ──────────────────

_HINT = "--store keyring uses Windows Credential Manager"


def _on_windows_with_an_empty_keyring(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("cloudflare_toolkit.cred_store.platform.system", lambda: "Windows")
    monkeypatch.setitem(sys.modules, "keyring", _fake_keyring())


def test_no_token_on_windows_with_env_path_names_the_keyring(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _on_windows_with_an_empty_keyring(monkeypatch)
    argv = ["hsts", "apply", "--fqdn", "example.com", "--env-path", str(tmp_path / ".env")]
    assert main(argv) == 2
    assert _HINT in capsys.readouterr().err


def test_broker_verify_on_windows_with_env_path_names_the_keyring(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _on_windows_with_an_empty_keyring(monkeypatch)
    assert broker.main(["--verify", "--env-path", str(tmp_path / ".env")]) == 1
    assert _HINT in capsys.readouterr().err


@pytest.mark.parametrize(
    ("system", "extra"),
    [("Linux", ["--env-path"]), ("Windows", []), ("Windows", ["--store", "env", "--env-path"])],
)
def test_no_token_elsewhere_has_no_keyring_hint(
    system: str,
    extra: list[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _on_windows_with_an_empty_keyring(monkeypatch)
    monkeypatch.setattr("cloudflare_toolkit.cred_store.platform.system", lambda: system)
    if "--env-path" in extra:
        extra = [*extra, str(tmp_path / ".env")]
    assert main(["hsts", "apply", "--fqdn", "example.com", *extra]) == 2
    assert _HINT not in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv", [["hsts", "apply", "--help"], ["token", "preflight", "--help"]]
)
def test_env_path_help_names_the_keyring(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit):
        main(argv)
    assert _HINT in " ".join(capsys.readouterr().out.split())
