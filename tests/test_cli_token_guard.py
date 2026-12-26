"""A token holding a control character must never be printed by any command.

urllib rejects such an ``Authorization`` header with a message quoting it in full. The real
urllib runs here; only the socket connect is replaced, so nothing can reach a network.
"""
from __future__ import annotations

import http.client
import traceback
from collections.abc import Callable
from pathlib import Path

import pytest

from cloudflare_toolkit import _http, broker, cli

_BAD = "fake-cr-token-value\r"
_MARK = "fake-cr-token"


def _cft(*verb: str) -> Callable[[list[str]], int]:
    return lambda argv: cli.main([*verb, *argv])


_FQDN = ["--fqdn", "example.test"]
_COMMANDS: dict[str, tuple[Callable[[list[str]], int], list[str]]] = {
    "token-audit": (_cft("token", "audit"), []),
    "firewall-digest": (_cft("firewall", "digest"), _FQDN),
    "certmanager-preflight": (_cft("certmanager", "preflight"), _FQDN),
    "tls-status": (_cft("tls", "status"), _FQDN),
    "broker": (broker.main, ["--verify"]),
    "posture-report": (_cft("posture", "report"), _FQDN),
}


@pytest.fixture(autouse=True)
def offline_linux_host(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for key in ("CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ORIGIN_TLS_RW_TOKEN", "CF_ORIGIN_TLS_RW_TOKEN"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr("cloudflare_toolkit.cred_store.platform.system", lambda: "Linux")
    monkeypatch.chdir(tmp_path)

    def refuse(self: http.client.HTTPConnection) -> None:
        raise OSError("no network in tests")

    monkeypatch.setattr(http.client.HTTPSConnection, "connect", refuse)


@pytest.mark.parametrize("source", ["stored", "argv"])
@pytest.mark.parametrize("name", list(_COMMANDS))
def test_command_never_prints_a_token_with_a_control_character(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    name: str,
    source: str,
) -> None:
    run, base = _COMMANDS[name]
    argv = list(base)
    if source == "stored":
        monkeypatch.setenv("CLOUDFLARE_API_TOKEN", _BAD)
    else:
        argv += ["--token", _BAD]
        if name == "broker":
            argv += ["--zone-id", "z", "--env-path", ".env"]
    raised = ""
    code: object = None
    try:
        code = run(argv)
    except SystemExit as exc:
        code = exc.code
    except Exception:  # noqa: BLE001 -- an uncaught error is what the operator would see
        raised = traceback.format_exc()

    captured = capsys.readouterr()
    assert _MARK not in captured.out + captured.err + raised
    assert not raised
    assert code
    assert "contains whitespace" in captured.err
    assert not Path(".env").exists()


@pytest.mark.parametrize("call", ["get", "delete"])
def test_http_helpers_refuse_the_token_without_quoting_it(call: str) -> None:
    helper = _http.api_get if call == "get" else _http.api_delete
    with pytest.raises(ValueError, match="contains whitespace") as refused:
        helper(_BAD, "/zones")

    assert _MARK not in str(refused.value)
