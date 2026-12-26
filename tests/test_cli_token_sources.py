"""Where a token comes from: a store refusing a read is a message, an empty one is not swapped."""
from __future__ import annotations

import argparse
import importlib.metadata
from collections.abc import Callable
from pathlib import Path

import pytest

from cloudflare_toolkit import broker, cli
from cloudflare_toolkit.cli._shared import resolve_cli_token


class _RefusingStore:
    def retrieve(self, key: str) -> str | None:
        raise RuntimeError("the store refused the read")


def _cft(*verb: str) -> Callable[[list[str]], int]:
    return lambda argv: cli.main([*verb, *argv])


@pytest.mark.parametrize(
    ("run", "argv", "code"),
    [
        (_cft("token", "audit"), [], 2),
        (_cft("firewall", "digest"), ["--fqdn", "example.test"], 2),
        (_cft("posture", "report"), ["--fqdn", "example.test"], 2),
        (_cft("certmanager", "preflight"), ["--fqdn", "example.test"], 2),
        (_cft("tls", "status"), ["--fqdn", "example.test"], 2),
        (broker.main, ["--verify"], 1),
    ],
    ids=["token-audit", "firewall-digest", "posture-report", "certmanager", "tls-status", "broker"],
)
def test_store_refusal_on_read_is_a_message(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    run: Callable[[list[str]], int],
    argv: list[str],
    code: int,
) -> None:
    def refusing(*_args: object, **_kwargs: object) -> _RefusingStore:
        return _RefusingStore()

    monkeypatch.setattr("cloudflare_toolkit.cred_store.make_store", refusing)

    assert run(argv) == code
    assert "the store refused the read" in capsys.readouterr().err


def test_cft_runs_without_installed_package_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(name: str) -> str:
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "version", missing)
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--version"])
    assert exit_info.value.code == 0


def test_cft_does_not_swap_the_stored_token_for_an_empty_one(tmp_path: Path) -> None:
    env = tmp_path / "creds.env"
    env.write_text("CLOUDFLARE_API_TOKEN=stored-token-value\n")
    args = argparse.Namespace(token="", token_stdin=False, store="env", env_path=str(env))
    assert resolve_cli_token(args, "cloudflare") != "stored-token-value"
