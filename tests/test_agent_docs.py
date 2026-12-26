"""AGENTS.md, the examples and the Claude skill stay true to the `cft` parser.

Everything runs offline: the examples go to `examples/fake_cloudflare.py`.
"""
from __future__ import annotations

import importlib.machinery
import io
import json
import os
import re
import shutil
import subprocess
import sys
import types
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

from cloudflare_toolkit import cli

REPO = Path(__file__).resolve().parents[1]
EXAMPLES = REPO / "examples"
SKILL = REPO / ".claude" / "skills" / "cloudflare-toolkit" / "SKILL.md"
PY_RECIPES = ["dns_records.py", "firewall_events.py", "hsts_tls.py", "resolve_credentials.py"]
SH_RECIPES = ["dns.sh", "firewall.sh", "hsts_tls.sh", "credentials.sh"]
PLACEHOLDER = "example-placeholder-not-a-token"  # noqa: S105

#: The verbs that change nothing; only these may run without a permission prompt.
READ_ONLY = {
    "dns list", "firewall digest", "tls status", "tls plan", "posture report", "token verify",
    "token audit", "token preflight", "tunnel list", "tunnel ingress", "access app-list",
    "access app-show", "access policy-list",
}


def _choices(argv: list[str], capsys: pytest.CaptureFixture[str]) -> list[str]:
    with pytest.raises(SystemExit) as exit_info:
        cli.main([*argv, "--help"])
    assert exit_info.value.code == 0, argv
    found = re.search(r"\{([a-z0-9,\-]+)\}", capsys.readouterr().out)
    assert found, argv
    return found.group(1).split(",")


def _verbs(capsys: pytest.CaptureFixture[str]) -> set[str]:
    return {
        f"{noun} {verb}"
        for noun in _choices([], capsys)
        for verb in _choices([noun], capsys)
    }


def _run(argv: list[str], tmp_path: Path, **extra: str) -> str:
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "PYTHONPATH": str(REPO / "src"),
        "PYTHONDONTWRITEBYTECODE": "1",
        **extra,
    }
    proc = subprocess.run(  # noqa: S603
        argv, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout + proc.stderr


@pytest.mark.parametrize("name", PY_RECIPES)
def test_python_recipe_runs_offline(name: str, tmp_path: Path) -> None:
    _run([sys.executable, str(EXAMPLES / name), "--help"], tmp_path)
    for _ in range(2):  # the second run finds the first one's files
        out = _run([sys.executable, str(EXAMPLES / name), "--fake"], tmp_path)
        assert out.strip()
        assert PLACEHOLDER not in out


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
@pytest.mark.parametrize("name", SH_RECIPES)
def test_cli_recipe_runs_offline(name: str, tmp_path: Path) -> None:
    fake = f"{sys.executable} {EXAMPLES / 'fake_cft.py'}"
    _run(["sh", str(EXAMPLES / name), "--help"], tmp_path, CFT=fake)
    for _ in range(2):  # the second run finds the first one's files
        out = _run(
            ["sh", str(EXAMPLES / name)], tmp_path, CFT=fake, CLOUDFLARE_API_TOKEN=PLACEHOLDER
        )
        assert PLACEHOLDER not in out
        assert not (tmp_path / ".env").exists()


def test_every_recipe_is_covered() -> None:
    helpers = {"_common.py", "fake_cft.py", "fake_cloudflare.py", "README.md"}
    found = {p.name for p in EXAMPLES.iterdir() if p.is_file()}
    assert found - helpers == set(PY_RECIPES + SH_RECIPES)


def test_agents_md_maps_exactly_the_cft_verbs(capsys: pytest.CaptureFixture[str]) -> None:
    text = (REPO / "AGENTS.md").read_text(encoding="utf-8")
    mapped = set(re.findall(r"^\| `cft ([a-z]+ [a-z\-]+)` \|", text, re.MULTILINE))
    assert mapped == _verbs(capsys)


def test_there_is_one_skill_and_it_pre_approves_only_reads(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert list((REPO / ".claude" / "skills").rglob("SKILL.md")) == [SKILL]
    head, body = SKILL.read_text(encoding="utf-8").split("---\n", 2)[1:]
    line = re.search(r"^allowed-tools: (.+)$", head, re.MULTILINE)
    assert line
    allowed = line.group(1).split(", ")
    assert all(re.fullmatch(r"Bash\(cft [^)]+\)", entry) for entry in allowed), allowed

    verbs = _verbs(capsys)
    approved = {
        m.group(1)
        for entry in allowed
        if (m := re.fullmatch(r"Bash\(cft ([a-z]+ [a-z\-]+):\*\)", entry))
    }
    assert approved == READ_ONLY <= verbs
    assert len(allowed) == len(approved) + 2  # and `cft --help`, `cft --version`
    # Every verb is named, as a read or among those that need a yes.
    assert not {verb for verb in verbs if not re.search(rf"`(cft\s+)?{verb}\b", body)}


def _access() -> dict[str, str]:
    """The Access column of the AGENTS.md subcommand map, by verb."""
    text = (REPO / "AGENTS.md").read_text(encoding="utf-8")
    return dict(re.findall(r"^\| `cft ([a-z]+ [a-z\-]+)` \| ([^|]+?) \|", text, re.MULTILINE))


def test_the_skill_reads_and_confirms_what_agents_md_says() -> None:
    body = SKILL.read_text(encoding="utf-8")
    reading = body.split("## Reading", 1)[1].split("```", 1)[0]
    changing = body.split("## Changing anything", 1)[1]
    writes = {verb for verb, access in _access().items() if access.startswith("write")}
    assert not {v for v in writes if re.search(rf"`(cft\s+)?{v}`", reading)}
    assert not {v for v in writes if not re.search(rf"`(cft\s+)?{v}`", changing)}


@pytest.mark.parametrize("doc", ["README.md", "docs/automation-quickstart.md"])
def test_docs_name_every_write_without_a_gate(
    doc: str, capsys: pytest.CaptureFixture[str]
) -> None:
    ungated: set[str] = set()
    for verb, access in _access().items():
        if not access.startswith("write"):
            continue
        with pytest.raises(SystemExit):
            cli.main([*verb.split(), "--help"])
        if not re.search(r"--(yes|plan-sha256|approved)\b", capsys.readouterr().out):
            ungated.add(verb)
    paragraphs = (REPO / doc).read_text(encoding="utf-8").split("\n\n")
    named = [p for p in paragraphs if "have no gate" in " ".join(p.split())]
    assert len(named) == 1
    assert set(re.findall(r"`([a-z]+ [a-z\-]+)`", named[0])) & _verbs(capsys) == ungated


# ── read/write classing against the code ──────────────────────────────────────

_ZONE = "/zones/z1"
_ACCT = "/accounts/acct1"
_AOP = f"{_ZONE}/origin_tls_client_auth"
_APP: dict[str, object] = {
    "id": "app1", "name": "web", "domain": "web.example.com", "policies": [],
}
_POLICY: dict[str, object] = {
    "id": "pol1", "name": "staff", "decision": "allow", "include": [{"everyone": {}}],
}
_TUNNEL = {"id": "tun1", "name": "web", "config_src": "cloudflare"}
_RECORD = {
    "id": "r1", "type": "CNAME", "name": "app.example.com", "content": "example.com",
    "proxied": True, "ttl": 1,
}
_PERMISSIONS = [
    "Zone Read", "DNS Write", "Zone Settings Write", "Analytics Read",
    "SSL and Certificates Write",
]
_EVENT = {"action": "block", "datetime": "2026-01-01T00:00:00Z", "rayName": "ray1"}
_RANGES = {"ipv4_cidrs": ["192.0.2.0/24"], "ipv6_cidrs": ["2001:db8::/32"]}


class _Api:
    """Answers every request the verbs make and records the ones that would change something."""

    def __init__(self) -> None:
        self.writes: list[tuple[str, str]] = []

    def __call__(self, request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        url = urllib.parse.urlsplit(request.full_url)
        path = url.path.removeprefix("/client/v4")
        query = dict(urllib.parse.parse_qsl(url.query))
        method = request.get_method()
        assert url.netloc == "api.cloudflare.com"
        if path == "/graphql":  # a query
            events = {"viewer": {"zones": [{"firewallEventsAdaptive": [_EVENT]}]}}
            return io.BytesIO(json.dumps({"data": events, "errors": None}).encode())
        if method == "GET":
            result = self._read(path, query, request.full_url)
        else:
            self.writes.append((method, path))
            data = request.data
            sent: dict[str, object] = json.loads(data) if isinstance(data, bytes) else {}
            result = {"id": "new1", **sent}
        return io.BytesIO(
            json.dumps(
                {"success": True, "result": result, "result_info": {"total_pages": 1}}
            ).encode()
        )

    def _read(self, path: str, query: dict[str, str], url: str) -> object:
        if path == "/zones":
            named = query.get("name") == "example.com"
            return [{"id": "z1", "name": "example.com", "status": "active"}] if named else []
        if path == f"{_ZONE}/dns_records":
            return [_RECORD] if all(_RECORD.get(k) == v for k, v in query.items()
                                    if k in ("name", "type")) else []
        if path.endswith("/entrypoint"):
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)  # type: ignore[arg-type]
        sts = {"enabled": True, "max_age": 300, "include_subdomains": False, "nosniff": False}
        permissions = [{"permission_groups": [{"name": n} for n in _PERMISSIONS]}]
        table: dict[str, object] = {
            _ZONE: {"name": "example.com"},
            f"{_ZONE}/settings/security_header": {"value": {"strict_transport_security": sts}},
            f"{_ZONE}/settings/min_tls_version": {"value": "1.0"},
            _AOP: [],
            f"{_AOP}/settings": {"enabled": True},
            f"{_AOP}/hostnames/certificates": [],
            f"{_AOP}/hostnames/app.example.com": {},
            "/user/tokens/verify": {"id": "t1", "status": "active"},
            "/user/tokens/t1": {"policies": permissions},
            "/accounts": [{"id": "acct1"}],
            f"{_ZONE}/rulesets": [],
            f"{_ACCT}/cfd_tunnel": [_TUNNEL] if query.get("name", "web") == "web" else [],
            f"{_ACCT}/cfd_tunnel/tun1/configurations": {"config": {}},
            f"{_ACCT}/cfd_tunnel/tun1/token": "connector-placeholder",
            f"{_ACCT}/access/apps": [_APP],
            f"{_ACCT}/access/apps/app1": _APP,
            f"{_ACCT}/access/policies": [_POLICY],
            f"{_ACCT}/access/policies/pol1": _POLICY,
            "/ips": {**_RANGES, "etag": "live"},
        }
        if path in table:
            return table[path]
        if path.startswith(f"{_ZONE}/settings/"):
            return {"value": "off"}
        raise AssertionError(f"the fake API has no answer for GET {path}")


class _Keyring:
    """A stand-in for `keyring` that records what would be written."""

    def __init__(self) -> None:
        self.writes: list[str] = []
        self.values: dict[str, str] = {}

    def get_password(self, _service: str, key: str) -> str | None:
        return self.values.get(key)

    def set_password(self, _service: str, key: str, value: str) -> None:
        self.writes.append(key)
        self.values[key] = value

    def delete_password(self, _service: str, key: str) -> None:
        self.writes.append(key)


_TLS = "--fqdn app.example.com --cert-file cert.pem --key-file key.pem"
_PLAN = "--fqdn app.example.com --cert-file cert.pem --expected-zone example.com " \
    "--hostname app.example.com"
_AT = "--account-id acct1"
_LOGS = "--log-path events.log --state-path state.json"

#: How to run each verb to its effect. `{digest}` is taken from the matching `plan`.
RUNS = {
    "dns list": "--fqdn example.com",
    "dns create": "--fqdn new.example.com --target example.com --yes",
    "dns update": "--fqdn app.example.com --target other.example.com --yes",
    "dns delete": "--fqdn app.example.com --yes",
    "firewall digest": "--fqdn example.com",
    "firewall ingest": f"--fqdn example.com {_LOGS}",
    "hsts apply": "--fqdn example.com --yes",
    "hsts disable": "--fqdn example.com --yes",
    "tls status": "--fqdn example.com",
    "tls plan": _PLAN,
    "tls provision": f"{_TLS} --enable --yes",
    "tls apply": f"{_PLAN} --key-file key.pem --plan-sha256 {{digest}}",
    "tls disable": "--fqdn example.com --yes",
    "token store": "--zone-id z1 --env-path store.env --token-stdin",
    "token verify": "",
    "token audit": "",
    "token preflight": "",
    "certmanager preflight": "--fqdn app.example.com",
    "posture report": "--fqdn example.com",
    "ip freshness": "--snapshot snapshot.json",
    "tunnel list": _AT,
    "tunnel create": f"{_AT} --name other --yes",
    "tunnel ingress": f"{_AT} --name web",
    "tunnel set-ingress": f"{_AT} --name web --rule app.example.com=http://app:80 --yes",
    "tunnel token": f"{_AT} --name web",
    "access app-list": _AT,
    "access app-show": f"{_AT} --name web",
    "access app-create": f"{_AT} --name other --domain other.example.com --yes",
    "access app-attach-policy": f"{_AT} --name web --policy staff --yes",
    "access app-delete": f"{_AT} --name web --yes",
    "access policy-list": _AT,
    "access policy-create": f"{_AT} --name other --decision allow --include-email a@b.test --yes",
    "access policy-update": f"{_AT} --name staff --decision deny --yes",
    "access policy-delete": f"{_AT} --name staff --yes",
}
#: Read verbs whose finished run is not exit 0: failing checks, or a pending plan.
_READ_EXITS = {"posture report": 1}
_PLANNED = {"tls apply": "tls plan"}


def _files(root: Path) -> dict[str, bytes]:
    return {str(p): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def _effects(
    verb: str,
    flags: str,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, list[object]]:
    """Run *verb* against the fakes; return its exit code and everything it changed."""
    api, keyring = _Api(), _Keyring()
    errors = types.ModuleType("keyring.errors")
    module = types.ModuleType("keyring")
    module.__spec__ = importlib.machinery.ModuleSpec("keyring", None)
    for name in ("get_password", "set_password", "delete_password"):
        setattr(module, name, getattr(keyring, name))
    setattr(module, "errors", errors)  # noqa: B010
    monkeypatch.setitem(sys.modules, "keyring", module)
    monkeypatch.setitem(sys.modules, "keyring.errors", errors)
    monkeypatch.setattr(urllib.request, "urlopen", api)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", PLACEHOLDER)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "cert.pem").write_text("CERT-PLACEHOLDER\n", encoding="utf-8")
    (tmp_path / "key.pem").write_text("KEY-PLACEHOLDER\n", encoding="utf-8")
    (tmp_path / "snapshot.json").write_text(
        json.dumps({**_RANGES, "etag": "live", "fetched_at": "then"}), encoding="utf-8"
    )

    args = RUNS[verb]
    if "{digest}" in args:
        planner = _PLANNED[verb]
        cli.main([*planner.split(), *RUNS[planner].split()])
        printed = capsys.readouterr().out
        found = re.search(r'(?:APPROVED_PLAN=|"plan_sha256": ")([0-9a-f]+)', printed)
        assert found, f"{planner} printed no digest"
        args = args.format(digest=found.group(1))
    api.writes.clear()
    before = _files(tmp_path)
    monkeypatch.setattr(sys, "stdin", io.StringIO(f"{PLACEHOLDER}\n"))
    code = cli.main([*verb.split(), *args.split(), *flags.split()])
    after = _files(tmp_path)
    local = sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))
    return code, [*api.writes, *local, *keyring.writes]


def test_every_verb_has_a_classing_run(capsys: pytest.CaptureFixture[str]) -> None:
    assert set(RUNS) == _verbs(capsys) == set(_access())


@pytest.mark.parametrize("verb", sorted(RUNS))
def test_agents_md_classes_each_verb_as_the_code_behaves(
    verb: str,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    access = _access()[verb]
    code, changed = _effects(verb, "", monkeypatch, tmp_path, capsys)
    if access.startswith("write"):
        assert changed, f"{verb} is marked {access!r} but changed nothing (exit {code})"
    else:
        # A read that stopped early would prove nothing: it has to finish.
        assert code == _READ_EXITS.get(verb, 0), f"{verb} did not finish: exit {code}"
        assert not changed, f"{verb} is marked {access!r} but changed {changed}"


@pytest.mark.parametrize("verb", ["certmanager preflight", "ip freshness"])
def test_a_flag_marked_as_writing_does_write(
    verb: str,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    flag = re.search(r"`(--[a-z\-]+)` writes", _access()[verb])
    assert flag
    code, changed = _effects(verb, flag.group(1), monkeypatch, tmp_path, capsys)
    assert changed, f"{verb} {flag.group(1)} changed nothing (exit {code})"


def test_the_flagged_writes_are_the_ones_tested() -> None:
    flagged = {verb for verb, access in _access().items() if "` writes" in access}
    assert flagged == {"certmanager preflight", "ip freshness"}
