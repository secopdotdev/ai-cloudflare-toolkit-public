"""What the operator sees and names: the credential file, error text, local files and help.

Fakes only: no network and no real keyring.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import types
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from cloudflare_toolkit import broker, firewall, origin_tls
from cloudflare_toolkit.cli import main

REPO = Path(__file__).resolve().parents[1]
# Shaped like a token, leading dash included: it may be neither printed nor taken for a flag name.
_SECRET = "-Fake0Secret1Value2That3Must4Never5Print"  # noqa: S105


class _Keyring:
    def __init__(self, error: Exception | None = None) -> None:
        self.values = {"CLOUDFLARE_API_TOKEN": "keyring-token"}
        self.error = error

    def get_password(self, _service: str, key: str) -> str | None:
        if self.error:
            raise self.error
        return self.values.get(key)

    def set_password(self, _service: str, key: str, value: str) -> None:
        if self.error:
            raise type(self.error)(f"refused {value}")
        self.values[key] = value


def _windows(monkeypatch: pytest.MonkeyPatch, keyring: _Keyring) -> None:
    module = types.ModuleType("keyring")
    for name in ("get_password", "set_password"):
        setattr(module, name, getattr(keyring, name))
    monkeypatch.setitem(sys.modules, "keyring", module)
    monkeypatch.setattr("platform.system", lambda: "Windows")


def _record_tokens(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    sent: list[str] = []

    def urlopen(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        sent.append(request.get_header("Authorization") or "")
        return io.BytesIO(b'{"success": true, "result": {"status": "active"}}')

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    return sent


# ── an explicit --env-path selects the file, on Windows too ──────────────────


def test_windows_reads_the_token_of_the_named_env_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _windows(monkeypatch, _Keyring())
    sent = _record_tokens(monkeypatch)
    env = tmp_path / "narrow.env"
    env.write_text("CLOUDFLARE_API_TOKEN=narrow-token\n", encoding="utf-8")

    assert main(["token", "verify", "--env-path", str(env)]) == 0
    assert sent == ["Bearer narrow-token"]


def test_windows_stores_into_the_named_env_file_and_leaves_the_keyring(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    keyring = _Keyring()
    _windows(monkeypatch, keyring)
    monkeypatch.setattr(sys, "stdin", io.StringIO("new-token\n"))
    env = tmp_path / "new.env"

    code = main(["token", "store", "--token-stdin", "--zone-id", "z", "--env-path", str(env)])

    assert code == 0
    assert "CLOUDFLARE_API_TOKEN=new-token" in env.read_text(encoding="utf-8")
    assert keyring.values == {"CLOUDFLARE_API_TOKEN": "keyring-token"}


@pytest.mark.parametrize(("extra", "backend"), [([], "keyring"), (["--env-path", "x"], "env")])
def test_windows_preflight_names_the_backend_auto_takes(
    extra: list[str],
    backend: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    _windows(monkeypatch, _Keyring())
    monkeypatch.chdir(tmp_path)

    main(["token", "preflight", *extra])

    assert f"--store auto uses: {backend}\n" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("argv", "code"), [(["verify"], 2), (["store", "--token-stdin", "--zone-id", "z"], 1)]
)
def test_a_keyring_backend_error_is_a_message_without_the_token(
    argv: list[str],
    code: int,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    class BackendError(Exception):
        pass

    _windows(monkeypatch, _Keyring(BackendError("locked")))
    monkeypatch.setattr(sys, "stdin", io.StringIO("new-token\n"))

    assert main(["token", *argv]) == code
    err = capsys.readouterr().err
    assert "ERROR:" in err and "BackendError" in err
    assert "new-token" not in err


# ── argument errors do not repeat values ─────────────────────────────────────


@pytest.mark.parametrize(
    "argv",
    [
        ["token", "verify", "--token-stdin", _SECRET],
        ["token", "verify", f"--token-stdin={_SECRET}"],
        ["token", "preflight", "--token", _SECRET],
        ["ip", "freshness", f"--token={_SECRET}"],
        ["token", "verify", "--store", _SECRET[1:]],
        ["token", "verify", "--account-id", _SECRET[1:] + "!"],
        ["token", "verify", f"--to={_SECRET}"],
        [_SECRET[1:]],
    ],
    ids=[
        "after-stdin-flag", "stdin-equals", "verb-without-token", "equals", "choice",
        "bad-id", "ambiguous", "as-a-noun",
    ],
)
def test_an_argument_error_does_not_print_the_value(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as stopped:
        main(argv)

    assert stopped.value.code == 2
    err = capsys.readouterr().err
    assert "error:" in err
    assert _SECRET[1:] not in err


def test_an_argument_error_still_names_an_unknown_option(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit):
        main(["token", "preflight", "--token", _SECRET])

    assert "--token" in capsys.readouterr().err


def test_the_broker_module_does_not_print_the_value_either(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit):
        broker.main(["--token-stdin", _SECRET])

    assert _SECRET[1:] not in capsys.readouterr().err


def test_the_broker_module_prints_no_deprecation_notice(
    capsys: pytest.CaptureFixture[str],
) -> None:
    broker.main(["--verify", "--dry-run", "--store", "keyring"])

    assert "deprecat" not in capsys.readouterr().err.lower()


# ── tls ──────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("approved", "shown"), [(_SECRET[1:], False), ("a" * 64, True), ("A" * 63, False)]
)
def test_tls_apply_repeats_an_approval_only_if_it_is_a_digest(
    approved: str,
    shown: bool,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    def plan(*_a: object, **_k: object) -> dict[str, Any]:
        return {"apply_blocked": None, "conflicts": []}

    monkeypatch.setattr(origin_tls, "build_plan", plan)
    monkeypatch.chdir(tmp_path)
    Path("c.pem").write_text("CERT-PLACEHOLDER\n", encoding="utf-8")
    Path(".env").write_text(f"CLOUDFLARE_API_TOKEN={approved}\n", encoding="utf-8")

    code = main([
        "tls", "apply", "--fqdn", "example.com", "--cert-file", "c.pem", "--key-file", "c.pem",
        "--hostname", "app.example.com", "--expected-zone", "example.com",
        "--env-path", ".env", "--approval-env-key", "CLOUDFLARE_API_TOKEN",
    ])

    assert code == 3
    assert (approved in capsys.readouterr().err) is shown


def _zone_without_certs(monkeypatch: pytest.MonkeyPatch) -> None:
    def urlopen(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        url = urllib.parse.urlsplit(request.full_url)
        result: object = []
        if url.path.endswith("/zones"):
            result = [{"id": "z1", "name": "example.com"}]
        elif url.path.endswith("/zones/z1"):
            result = {"name": "example.com"}
        elif url.path.endswith("/settings"):
            result = {"enabled": False}
        elif "/hostnames/app." in url.path:
            result = {}
        return io.BytesIO(json.dumps({"success": True, "result": result}).encode())

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)


_PROVISION = ["tls", "provision", "--key-file", "c.pem", "--dry-run"]
_PLAN = ["tls", "plan", "--hostname", "app.example.com", "--expected-zone", "example.com"]


@pytest.mark.parametrize("verb", [_PROVISION, _PLAN], ids=["provision", "plan"])
@pytest.mark.parametrize(
    ("cn", "warns"),
    [("example.com origin pull", False), ("my client", True), ("", True)],
)
def test_tls_warns_when_the_certificate_has_another_subject_cn(
    verb: list[str],
    cn: str,
    warns: bool,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    _zone_without_certs(monkeypatch)
    def subject_cn(_pem: str) -> str:
        return cn

    monkeypatch.setattr(origin_tls, "cert_subject_cn", subject_cn)
    monkeypatch.chdir(tmp_path)
    Path("c.pem").write_text("CERT-PLACEHOLDER\n", encoding="utf-8")

    code = main([*verb, "--fqdn", "example.com", "--cert-file", "c.pem", "--token", "t"])

    assert code == 0
    err = capsys.readouterr().err
    assert ("subject CN" in err and "example.com origin pull" in err) is warns


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")
def test_the_readme_certificate_command_makes_a_certificate_of_ours(tmp_path: Path) -> None:
    readme = (REPO / "README.md").read_text(encoding="utf-8").replace("\\\n", " ")
    line = next(ln for ln in readme.splitlines() if ln.startswith("openssl req"))
    argv = [shutil.which("openssl") or "", *__import__("shlex").split(line)[1:]]

    subprocess.run(argv, cwd=tmp_path, check=True, capture_output=True, timeout=60)  # noqa: S603

    pem = (tmp_path / "client.pem").read_text(encoding="utf-8")
    assert origin_tls.cert_subject_cn(pem) == "example.com origin pull"


# ── firewall ─────────────────────────────────────────────────────────────────


def _events(monkeypatch: pytest.MonkeyPatch, events: list[dict[str, str]]) -> None:
    def urlopen(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        if request.full_url.endswith("/graphql"):
            data = {"viewer": {"zones": [{"firewallEventsAdaptive": events}]}}
            return io.BytesIO(json.dumps({"data": data}).encode())
        zone = [{"id": "z1", "name": "example.com"}]
        return io.BytesIO(json.dumps({"success": True, "result": zone}).encode())

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)


_DIGEST = ["firewall", "digest", "--fqdn", "example.com", "--token", "t"]


@pytest.mark.parametrize("extra", [[], ["--json"]], ids=["table", "json"])
def test_no_events_leaves_stdout_empty_and_names_the_permission(
    extra: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _events(monkeypatch, [])

    assert main([*_DIGEST, *extra]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "No events" in captured.err and "Analytics Read" in captured.err


@pytest.mark.parametrize("action", ["managed_challenge", "jschallenge"])
def test_every_challenge_counts_as_challenged(
    action: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _events(monkeypatch, [{"action": action, "clientIP": "198.51.100.7"}])

    assert main(_DIGEST) == 0
    out = capsys.readouterr().out
    assert "TOP SOURCE IPs" in out and "198.51.100.7" in out


@pytest.mark.parametrize("hours", ["0", "-3"])
def test_a_window_below_one_hour_is_refused(
    hours: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _events(monkeypatch, [])

    with pytest.raises(SystemExit) as stopped:
        main([*_DIGEST, "--hours", hours])
    assert stopped.value.code == 2


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_the_event_log_is_created_private(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _events(monkeypatch, [])
    old = os.umask(0o022)
    try:
        firewall.fetch_events("t", "example.com", tmp_path / "events.log", tmp_path / "s.json")
    finally:
        os.umask(old)

    assert (tmp_path / "events.log").stat().st_mode & 0o777 == 0o600


# ── help and recipes ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("verb", [["token", "store"], ["firewall", "ingest"]], ids=" ".join)
def test_help_says_an_ungated_write_is_ungated(
    verb: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit):
        main([*verb, "--help"])

    assert "Writes at once: it has no confirmation flag." in " ".join(
        capsys.readouterr().out.split()
    )


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
def test_the_dns_recipe_takes_the_record_to_preview(tmp_path: Path) -> None:
    proc = subprocess.run(  # noqa: S603
        ["sh", str(REPO / "examples" / "dns.sh"), "example.com", "www.example.com"],  # noqa: S607
        cwd=tmp_path, env={"PATH": os.environ["PATH"], "CFT": "echo"},
        capture_output=True, text=True, timeout=60, check=True,
    )

    assert "dns update --fqdn www.example.com" in proc.stdout
    assert "dns delete --fqdn www.example.com --dry-run" in proc.stdout


def test_the_fake_cft_runs_where_the_default_store_is_the_keyring(tmp_path: Path) -> None:
    script = REPO / "examples" / "fake_cft.py"
    code = (
        "import platform, runpy, sys\n"
        "platform.system = lambda: 'Windows'\n"
        "sys.modules['keyring'] = None\n"
        f"sys.path.insert(0, {str(script.parent)!r})\n"
        "sys.argv = ['fake_cft.py', 'token', 'verify']\n"
        f"runpy.run_path({str(script)!r}, run_name='__main__')\n"
    )
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True, timeout=60,
        env={"PATH": os.environ["PATH"], "PYTHONPATH": str(REPO / "src")},
    )

    assert proc.returncode == 0, proc.stderr
    assert "OK" in proc.stdout
