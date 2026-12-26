"""Writes are confirmed, downgrades are refused, and a doubtful answer is never OK."""
from __future__ import annotations

import inspect
import io
import json
import sys
import textwrap
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from cloudflare_toolkit import broker, cli, firewall, origin_tls
from cloudflare_toolkit.cli import token as cli_token
from cloudflare_toolkit.cred_store import EnvStore
from cloudflare_toolkit.dns import CloudflareClient
from cloudflare_toolkit.hsts import apply_hsts

_ROOT = Path(__file__).resolve().parents[1]
_TOK = ["--token", "fake-token"]


def _ok(result: object) -> dict[str, Any]:
    return {"success": True, "errors": [], "result": result}


_REFUSED: dict[str, Any] = {"success": False, "errors": [{"message": "nope"}], "result": None}


class Api:
    """A fake Cloudflare: `routes` maps (method, path) to a whole reply. The one zone is z1."""

    def __init__(self, routes: dict[tuple[str, str], dict[str, Any]] | None = None) -> None:
        self.routes = routes or {}
        self.calls: list[tuple[str, str]] = []

    def __call__(self, request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        url = urllib.parse.urlsplit(request.full_url)
        path = url.path.removeprefix("/client/v4")
        method = request.get_method()
        self.calls.append((method, path))
        if path == "/zones":
            name = dict(urllib.parse.parse_qsl(url.query))["name"]
            reply = _ok([{"id": "z1", "name": name}] if name == "example.com" else [])
        else:
            reply = self.routes[(method, path)]
        return io.BytesIO(json.dumps(reply).encode())

    def writes(self) -> list[tuple[str, str]]:
        return [call for call in self.calls if call[0] != "GET"]


def _run(api: Api, *argv: str) -> int:
    with patch("urllib.request.urlopen", api):
        return cli.main([*argv, *_TOK])


# ── confirmation gates ───────────────────────────────────────────────────────

_HSTS = "/zones/z1/settings/security_header"
_AOP = "/zones/z1/origin_tls_client_auth"
_TUNNELS = "/accounts/acct1/cfd_tunnel"


def _hsts(**sts: object) -> Api:
    value = {"value": {"strict_transport_security": sts}}
    return Api({("GET", _HSTS): _ok(value), ("PATCH", _HSTS): _ok(value)})


def _gate_api() -> Api:
    api = _hsts(enabled=False, max_age=0)
    api.routes.update({
        ("GET", f"{_AOP}/settings"): _ok({"enabled": True}),
        ("PUT", f"{_AOP}/settings"): _ok({"enabled": False}),
        ("GET", _AOP): _ok([]),
        ("POST", _AOP): _ok({"id": "c1"}),
        ("POST", "/zones/z1/dns_records"): _ok({"id": "r1"}),
        ("GET", _TUNNELS): _ok([]),
        ("POST", _TUNNELS): _ok({"id": "t1"}),
    })
    return api


_GATED = {
    "hsts apply": ["hsts", "apply", "--fqdn", "app.example.com"],
    "tls disable": ["tls", "disable", "--fqdn", "app.example.com"],
    "tls provision": ["tls", "provision", "--fqdn", "app.example.com",
                      "--cert-file", "c.pem", "--key-file", "k.pem"],
    "dns create": ["dns", "create", "--fqdn", "app.example.com", "--target", "lb.example.com"],
    "tunnel create": ["tunnel", "create", "--account-id", "acct1", "--name", "web"],
}


@pytest.fixture(autouse=True)
def cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "c.pem").write_text("CERT-PLACEHOLDER\n", encoding="utf-8")
    (tmp_path / "k.pem").write_text("KEY-PLACEHOLDER\n", encoding="utf-8")


def _target(verb: str) -> str:
    return "acct1" if verb == "tunnel create" else "zone example.com"


@pytest.mark.parametrize("verb", sorted(_GATED))
def test_a_write_without_yes_is_refused_and_names_its_target(
    verb: str, capsys: pytest.CaptureFixture[str]
) -> None:
    api = _gate_api()
    assert _run(api, *_GATED[verb]) == 2
    assert api.writes() == []
    err = capsys.readouterr().err
    assert "--yes" in err
    assert _target(verb) in err


@pytest.mark.parametrize("verb", sorted(_GATED))
def test_a_dry_run_names_its_target(verb: str, capsys: pytest.CaptureFixture[str]) -> None:
    api = _gate_api()
    assert _run(api, *_GATED[verb], "--dry-run") == 0
    assert api.writes() == []
    out = capsys.readouterr().out
    assert _target(verb).removeprefix("zone ") in out


@pytest.mark.parametrize("verb", sorted(_GATED))
def test_yes_sends_the_write(verb: str) -> None:
    api = _gate_api()
    assert _run(api, *_GATED[verb], "--yes") == 0
    assert len(api.writes()) == 1


# ── HSTS downgrade ───────────────────────────────────────────────────────────

_STRONGER = [
    {"max_age": 31536000, "include_subdomains": True, "preload": False},
    {"max_age": 300, "include_subdomains": True, "preload": True},
]


@pytest.mark.parametrize("policy", _STRONGER)
@pytest.mark.parametrize("flag", ["--yes", "--dry-run"])
def test_hsts_apply_never_weakens_a_policy_by_itself(
    policy: dict[str, Any], flag: str, capsys: pytest.CaptureFixture[str]
) -> None:
    api = _hsts(enabled=True, nosniff=True, **policy)
    assert _run(api, "hsts", "apply", "--fqdn", "example.com", flag) == 1
    assert api.writes() == []
    assert "--allow-downgrade" in capsys.readouterr().err


@pytest.mark.parametrize("policy", _STRONGER)
def test_allow_downgrade_weakens_it(policy: dict[str, Any]) -> None:
    api = _hsts(enabled=True, nosniff=True, **policy)
    argv = ["hsts", "apply", "--fqdn", "example.com", "--yes", "--allow-downgrade"]
    assert _run(api, *argv) == 0
    assert api.writes() == [("PATCH", _HSTS)]


def test_the_library_refuses_the_downgrade_too() -> None:
    api = _hsts(enabled=True, max_age=31536000, preload=True)
    with patch("urllib.request.urlopen", api), pytest.raises(RuntimeError, match="preload"):
        apply_hsts("fake-token", "example.com", {})
    assert api.writes() == []


def test_an_unreadable_hsts_policy_is_not_overwritten() -> None:
    api = Api({("GET", _HSTS): _REFUSED})
    assert _run(api, "hsts", "apply", "--fqdn", "example.com", "--yes") == 1
    assert api.writes() == []


# ── library DNS client ───────────────────────────────────────────────────────


@pytest.mark.parametrize("bad", ["\r", "\n", "\x00"])
def test_the_dns_client_refuses_a_token_with_control_characters(bad: str) -> None:
    client = CloudflareClient(f"sentinel{bad}value")
    with patch("urllib.request.urlopen") as urlopen, pytest.raises(ValueError) as refused:
        client.get_zone_id("example.com")
    urlopen.assert_not_called()
    assert "sentinel" not in str(refused.value)


def test_a_refused_record_listing_is_an_error_not_an_empty_zone() -> None:
    api = Api({("GET", "/zones/z1/dns_records"): _REFUSED})
    assert _run(api, "dns", "list", "--fqdn", "example.com") == 1


@pytest.mark.parametrize("name", ["find_dns_record", "get_cname_target"])
def test_the_unchecked_record_lookups_are_gone(name: str) -> None:
    assert not hasattr(CloudflareClient, name)


def test_ensure_origin_pull_does_not_enable_unless_asked() -> None:
    assert inspect.signature(origin_tls.ensure_origin_pull).parameters["enable"].default is False


# ── token audit and preflight ────────────────────────────────────────────────

_VERIFY = "/user/tokens/verify"
_DETAIL = "/user/tokens/t1"
_ACTIVE = _ok({"id": "t1", "status": "active"})
_NOT_CHECKED = "resources and IP conditions not checked"


def _allow(*names: str) -> dict[str, Any]:
    return {"effect": "allow", "permission_groups": [{"name": n} for n in names]}


_DNS_POLICY = _allow("Zone Read", "DNS Write")


def _token(
    verify: dict[str, Any] = _ACTIVE, detail: dict[str, Any] | None = None
) -> Api:
    return Api({
        ("GET", _VERIFY): verify,
        ("GET", _DETAIL): detail or _ok({"policies": [_DNS_POLICY]}),
        ("GET", "/zones/z1/dns_records"): _ok([]),
    })


def _rows(capsys: pytest.CaptureFixture[str]) -> list[dict[str, Any]]:
    return [json.loads(line) for line in capsys.readouterr().out.splitlines()]


def test_the_audit_judges_only_the_use_cases_asked_for(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert _run(_token(), "token", "audit", "--use-case", "dns", "--json") == 0
    assert [r["use_case"] for r in _rows(capsys)] == ["dns"]


def test_use_case_is_repeatable(capsys: pytest.CaptureFixture[str]) -> None:
    argv = ["token", "audit", "--use-case", "dns", "--use-case", "firewall", "--json"]
    assert _run(_token(), *argv) == 1
    assert {r["use_case"]: r["missing"] for r in _rows(capsys)} == {
        "dns": [], "firewall": ["Analytics Read"],
    }


def test_there_is_no_broker_use_case() -> None:
    assert "broker" not in cli_token.REQUIRED_SCOPES


@pytest.mark.parametrize("extra", [[], ["--json"]])
def test_the_audit_says_what_it_did_not_check(
    extra: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    _run(_token(), "token", "audit", *extra)
    assert _NOT_CHECKED in capsys.readouterr().out


@pytest.mark.parametrize("extra", [[], ["--json"]])
def test_the_preflight_says_what_it_did_not_check(
    extra: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(_token(), "certmanager", "preflight", "--fqdn", "example.com", *extra) == 0
    assert _NOT_CHECKED in capsys.readouterr().out


def test_a_403_does_not_ask_for_a_wider_token(capsys: pytest.CaptureFixture[str]) -> None:
    error = urllib.error.HTTPError("u", 403, "x", {}, None)  # type: ignore[arg-type]
    replies = [io.BytesIO(json.dumps(_ACTIVE).encode()), error]
    with patch("urllib.request.urlopen", side_effect=replies):
        assert cli.main(["token", "audit", *_TOK]) == 2
    err = capsys.readouterr().err
    assert "optional" in err
    assert "give it" not in err


def test_an_audit_without_a_token_id_stops(capsys: pytest.CaptureFixture[str]) -> None:
    api = _token(verify=_ok({"status": "active"}))
    assert _run(api, "token", "audit") == 1
    assert api.calls == [("GET", _VERIFY)]
    assert "id" in capsys.readouterr().err


def test_a_preflight_without_a_token_id_is_not_a_pass(
    capsys: pytest.CaptureFixture[str],
) -> None:
    api = _token(verify=_ok({"status": "active"}))
    _run(api, "certmanager", "preflight", "--fqdn", "example.com", "--json")
    report = json.loads(capsys.readouterr().out)
    assert report["overall"] != "PASS"
    assert "Token has DNS Write" in [c["name"] for c in report["checks"]]


@pytest.mark.parametrize("run", ["cft", "broker"])
def test_verify_honours_not_before(
    run: str, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    reply = _ok({"id": "t1", "status": "active", "not_before": "2999-01-01T00:00:00Z"})
    with patch("urllib.request.urlopen", Api({("GET", _VERIFY): reply})):
        if run == "cft":
            rc = cli.main(["token", "verify", *_TOK])
        else:
            where = ["--store", "env", "--env-path", str(tmp_path / ".env")]
            rc = broker.main(["--verify", *_TOK, "--zone-id", "z1", *where])
    assert rc == 1
    out = capsys.readouterr()
    assert "not_before" in out.err
    assert "verification: OK" not in out.out


_NO_GROUPS: list[dict[str, Any]] = [
    {"effect": "deny", "permission_groups": []},
    {"effect": "deny"},
]
_DOUBTFUL_DETAILS: list[dict[str, Any]] = [
    *[_ok({"policies": [_DNS_POLICY, deny]}) for deny in _NO_GROUPS],
    {"success": False, "errors": [], "result": {"policies": [_DNS_POLICY]}},
    _ok({"status": "disabled", "policies": [_DNS_POLICY]}),
    _ok({"not_before": "2999-01-01T00:00:00Z", "policies": [_DNS_POLICY]}),
]


@pytest.mark.parametrize("detail", _DOUBTFUL_DETAILS)
def test_a_doubtful_detail_reply_is_not_ok(
    detail: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(_token(detail=detail), "token", "audit", "--use-case", "dns") == 1
    out, err = capsys.readouterr()
    assert "✓" not in out
    assert "cannot tell" in err


@pytest.mark.parametrize("detail", _DOUBTFUL_DETAILS)
def test_a_doubtful_detail_reply_fails_the_preflight(detail: dict[str, Any]) -> None:
    api = _token(detail=detail)
    assert _run(api, "certmanager", "preflight", "--fqdn", "example.com") == 1


def test_a_refused_verify_with_an_active_status_fails_the_audit() -> None:
    api = _token(verify={"success": False, "errors": [], "result": _ACTIVE["result"]})
    assert _run(api, "token", "audit", "--use-case", "dns") == 1


@pytest.mark.parametrize(
    ("created", "deleted"),
    [(_ok({}), _ok({})), (_ok({"id": "p1"}), _REFUSED)],
    ids=["no record id", "delete refused"],
)
def test_a_partly_failed_write_probe_is_not_a_pass(
    created: dict[str, Any], deleted: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    api = _token()
    api.routes[("POST", "/zones/z1/dns_records")] = created
    api.routes[("DELETE", "/zones/z1/dns_records/p1")] = deleted
    argv = ["certmanager", "preflight", "--fqdn", "example.com", "--write-probe", "--json"]
    _run(api, *argv)
    report = json.loads(capsys.readouterr().out)
    probe = next(c for c in report["checks"] if c["name"] == "Write access verified")
    assert probe["status"] != "PASS"
    assert report["overall"] != "PASS"


# ── credentials on disk and on the command line ──────────────────────────────


def _store(monkeypatch: pytest.MonkeyPatch, run: str, *extra: str) -> int:
    monkeypatch.setattr(sys, "stdin", io.StringIO("fake-token\n"))
    argv = ["--token-stdin", "--zone-id", "z1", "--env-path", ".env", *extra]
    return broker.main(argv) if run == "broker" else cli.main(["token", "store", *argv])


@pytest.mark.parametrize("run", ["cft", "broker"])
@pytest.mark.parametrize("store", ["auto", "env"])
def test_every_env_file_write_warns_once(
    run: str, store: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    assert _store(monkeypatch, run, "--store", store) == 0
    assert capsys.readouterr().err.count("cleartext") == 1


def test_a_dry_run_store_writes_and_warns_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _store(monkeypatch, "cft", "--store", "env", "--dry-run") == 0
    assert "cleartext" not in capsys.readouterr().err
    assert not Path(".env").exists()


def test_a_symlinked_env_file_is_followed(tmp_path: Path) -> None:
    (tmp_path / "real").mkdir()
    target = tmp_path / "real" / "secrets.env"
    target.write_text("MY_TOKEN=old\n", encoding="utf-8")
    link = tmp_path / ".env"
    link.symlink_to(target)

    EnvStore(link).store("MY_TOKEN", "new")

    assert link.is_symlink()
    assert target.read_text(encoding="utf-8") == "MY_TOKEN=new\n"


@pytest.mark.parametrize(
    ("argv", "code"),
    [
        (["token", "verify"], 2),
        (["token", "store", "--zone-id", "z1", "--env-path", ".env"], 2),
        (["broker", "--verify"], 1),
    ],
)
def test_an_empty_token_flag_is_refused(
    argv: list[str], code: int, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "stored-and-broader")
    with patch("urllib.request.urlopen") as urlopen:
        if argv[0] == "broker":
            rc = broker.main([*argv[1:], "--token", ""])
        else:
            rc = cli.main([*argv, "--token", ""])
    assert rc == code
    urlopen.assert_not_called()
    assert "empty" in capsys.readouterr().err
    assert not Path(".env").exists()


def test_secret_files_are_ignored_by_git() -> None:
    ignored = (_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert {"*.token", "*.key", "*.pem"} <= set(ignored)


# ── help text, docstrings and templates ──────────────────────────────────────


def _help(argv: list[str], capsys: pytest.CaptureFixture[str]) -> str:
    with pytest.raises(SystemExit):
        cli.main([*argv, "--help"])
    return " ".join(capsys.readouterr().out.split())


def test_env_path_help_does_not_call_it_required_on_linux(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert "auto on Linux" not in _help(["token", "verify"], capsys)


def test_token_store_help_does_not_offer_the_stored_value(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert "use the stored value" not in _help(["token", "store"], capsys)


def test_the_connector_token_example_creates_a_private_file(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert "umask 077" in _help(["tunnel", "token"], capsys)


def test_the_firewall_usage_example_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    doc = firewall.__doc__ or ""
    example = textwrap.dedent(doc.split("::\n", 1)[1])
    monkeypatch.setattr("platform.system", lambda: "Linux")
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "fake-token")
    def _nothing_written(**_kwargs: object) -> int:
        return 0

    monkeypatch.setattr(firewall, "fetch_events", _nothing_written)
    exec(example, {})  # noqa: S102 -- the module's own documented example
    assert "at least once" in doc


def test_the_caddy_snippet_says_who_else_it_admits() -> None:
    text = (_ROOT / "templates/caddy/snippets/cloudflare-allowlist.caddy").read_text()
    comments = " ".join(ln.lstrip("# ") for ln in text.splitlines() if ln.startswith("#"))
    assert "every Cloudflare customer" in comments
    assert "authenticated origin pulls" in comments.lower()
