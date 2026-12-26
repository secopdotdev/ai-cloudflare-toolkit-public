# ruff: noqa: S101, S105, S106, ANN001, ANN201, ANN202, ANN204, ANN401, E501
# pyright: basic
"""Tunnel, Access, DNS, HSTS and origin-pull operations against a fake API.

Nothing here reaches Cloudflare: `urlopen` is replaced, and an unrouted request fails the test.
"""
from __future__ import annotations

import io
import json
import urllib.error
from typing import Any
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import pytest

from cloudflare_toolkit import origin_tls
from cloudflare_toolkit.cli.__main__ import main as cft

_TOK = ["--token", "fake-token"]


class Envelope(dict):
    """A route answer that is the whole response body, not just its `result`."""


class Fake:
    """Answers `(method, path)` from `routes`; a callable route gets `(body, query)`."""

    def __init__(self, routes: dict[tuple[str, str], Any]) -> None:
        self.routes = routes
        self.calls: list[tuple[str, str, Any]] = []

    def __call__(self, req, timeout=None):
        method, url = req.get_method(), urlsplit(req.full_url)
        path = url.path.removeprefix("/client/v4")
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        body = json.loads(req.data) if req.data else None
        self.calls.append((method, path, body))
        if method == "GET" and path == "/zones":
            found = [{"id": "zone1", "name": "example.com"}] if query["name"] == "example.com" else []
            return _ok(found)
        if (method, path) not in self.routes:
            raise AssertionError(f"unexpected request: {method} {path}")
        answer = self.routes[(method, path)]
        if callable(answer):
            answer = answer(body, query)
        if isinstance(answer, Envelope):
            return io.BytesIO(json.dumps(answer).encode())
        return _ok(answer)

    def writes(self) -> list[tuple[str, str, Any]]:
        return [c for c in self.calls if c[0] != "GET"]


def _ok(result: Any) -> io.BytesIO:
    return io.BytesIO(json.dumps({"success": True, "result": result}).encode())


@pytest.fixture(autouse=True)
def _no_ambient_credentials(monkeypatch, tmp_path):
    monkeypatch.delenv("CLOUDFLARE_API_TOKEN", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)


def _run(fake: Fake, *argv: str) -> int:
    with patch("urllib.request.urlopen", fake):
        return cft([*argv, *_TOK])


# ── HSTS disable─────────────────────────────────────────────────────────

_HSTS = "/zones/zone1/settings/security_header"
_DISABLED = {"enabled": False, "max_age": 0, "include_subdomains": False, "nosniff": False, "preload": False}


def _hsts(enabled: bool) -> Fake:
    sts = {**_DISABLED, "enabled": enabled, "max_age": 15552000 if enabled else 0}
    return Fake({("GET", _HSTS): {"value": {"strict_transport_security": sts}}, ("PATCH", _HSTS): {}})


def test_hsts_disable_sends_the_whole_disabled_policy():
    fake = _hsts(True)
    assert _run(fake, "hsts", "disable", "--fqdn", "example.com", "--yes") == 0
    assert fake.writes() == [("PATCH", _HSTS, {"value": {"strict_transport_security": _DISABLED}})]


@pytest.mark.parametrize(("flags", "rc"), [([], 2), (["--dry-run"], 0), (["--dry-run", "--yes"], 0)])
def test_hsts_disable_writes_nothing_without_yes_or_under_dry_run(flags, rc):
    fake = _hsts(True)
    assert _run(fake, "hsts", "disable", "--fqdn", "example.com", *flags) == rc
    assert fake.writes() == []


def test_hsts_disable_of_a_disabled_zone_writes_nothing(capsys):
    fake = _hsts(False)
    assert _run(fake, "hsts", "disable", "--fqdn", "example.com", "--yes") == 0
    assert fake.writes() == []
    assert "already disabled" in capsys.readouterr().out


# ── tunnels──────────────────────────────────────────────────────────────

_T = "/accounts/acct1/cfd_tunnel"
_CFG = f"{_T}/t1/configurations"
_ACCT = ["--account-id", "acct1"]
_404 = {"service": "http_status:404"}


def _tunnel(tunnels: list[dict[str, Any]] | None = None, ingress: list[dict[str, Any]] | None = None) -> Fake:
    rows = [{"id": "t1", "name": "web", "config_src": "cloudflare"}] if tunnels is None else tunnels
    live = ingress or [{"hostname": "old.example.com", "service": "http://old:80"}, _404]
    return Fake({
        ("GET", _T): rows,
        ("POST", _T): {"id": "t9", "name": "new", "token": "SECRET-TOKEN"},
        ("GET", _CFG): {"config": {"ingress": live, "originRequest": {"connectTimeout": 10}}},
        ("PUT", _CFG): {},
        ("GET", f"{_T}/t1/token"): "SECRET-TOKEN",
    })


def test_tunnel_create_is_remotely_managed_and_prints_only_the_id(capsys):
    fake = _tunnel([])
    assert _run(fake, "tunnel", "create", *_ACCT, "--name", "new", "--yes") == 0
    assert fake.writes() == [("POST", _T, {"name": "new", "config_src": "cloudflare"})]
    out = capsys.readouterr()
    assert out.out == "t9\n"
    assert "SECRET-TOKEN" not in out.out + out.err


@pytest.mark.parametrize(("name", "flags", "rc"), [("web", [], 1), ("new", ["--dry-run"], 0)])
def test_tunnel_create_refuses_a_taken_name_and_dry_run_writes_nothing(name, flags, rc):
    fake = _tunnel()
    assert _run(fake, "tunnel", "create", *_ACCT, "--name", name, *flags) == rc
    assert fake.writes() == []


def test_tunnel_list_prints_live_tunnels(capsys):
    assert _run(_tunnel(), "tunnel", "list", *_ACCT) == 0
    assert capsys.readouterr().out == "t1\tcloudflare\tweb\n"


def test_tunnel_ingress_prints_the_configuration(capsys):
    assert _run(_tunnel(), "tunnel", "ingress", *_ACCT, "--name", "web") == 0
    assert json.loads(capsys.readouterr().out)["ingress"][0]["hostname"] == "old.example.com"


def test_tunnel_set_ingress_replaces_the_rules_and_adds_the_catch_all(capsys):
    fake = _tunnel()
    assert _run(fake, "tunnel", "set-ingress", *_ACCT, "--name", "web", "--rule", "a.example.com=http://a:80", "--yes") == 0
    wanted = [{"hostname": "a.example.com", "service": "http://a:80"}, _404]
    assert fake.writes() == [("PUT", _CFG, {"config": {"ingress": wanted, "originRequest": {"connectTimeout": 10}}})]
    assert "old.example.com" in capsys.readouterr().out  # the replaced configuration is on record


@pytest.mark.parametrize(("flags", "rc"), [([], 2), (["--dry-run"], 0)])
def test_tunnel_set_ingress_writes_nothing_without_yes_or_under_dry_run(flags, rc):
    fake = _tunnel()
    assert _run(fake, "tunnel", "set-ingress", *_ACCT, "--name", "web", "--rule", "a.example.com=http://a", *flags) == rc
    assert fake.writes() == []


def test_tunnel_set_ingress_takes_a_whole_config_file(tmp_path):
    config = {"ingress": [{"hostname": "a.example.com", "service": "http://a", "originRequest": {"access": {"required": True}}}, _404]}
    (tmp_path / "c.json").write_text(json.dumps(config))
    fake = _tunnel()
    assert _run(fake, "tunnel", "set-ingress", *_ACCT, "--name", "web", "--config-file", "c.json", "--yes") == 0
    assert fake.writes() == [("PUT", _CFG, {"config": config})]


@pytest.mark.parametrize("ingress", [[], [{"hostname": "a.example.com", "service": "http://a"}], [_404, _404], [{"hostname": "a"}, _404]])
def test_tunnel_set_ingress_refuses_an_invalid_config_file(ingress, tmp_path):
    (tmp_path / "c.json").write_text(json.dumps({"ingress": ingress}))
    fake = _tunnel()
    assert _run(fake, "tunnel", "set-ingress", *_ACCT, "--name", "web", "--config-file", "c.json", "--yes") == 1
    assert fake.writes() == []


@pytest.mark.parametrize("rows", [
    [{"id": "t2", "name": "web-2", "config_src": "cloudflare"}],
    [{"id": "t1", "name": "web", "config_src": "cloudflare"}, {"id": "t2", "name": "web", "config_src": "cloudflare"}],
    [{"id": "t1", "name": "web", "config_src": "local"}],
])
def test_tunnel_set_ingress_refuses_inexact_ambiguous_and_local_tunnels(rows):
    fake = _tunnel(rows)
    assert _run(fake, "tunnel", "set-ingress", *_ACCT, "--name", "web", "--rule", "a.example.com=http://a", "--yes") == 1
    assert fake.writes() == []


@pytest.mark.parametrize("extra", [
    {"originRequest": {"access": {"required": True, "teamName": "t", "audTag": ["x"]}}},
    {"path": "api"},
], ids=["originRequest", "path"])
def test_tunnel_set_ingress_rule_refuses_to_drop_per_rule_settings(extra, capsys):
    fake = _tunnel(ingress=[{"hostname": "old.example.com", "service": "http://old:80", **extra}, _404])
    assert _run(fake, "tunnel", "set-ingress", *_ACCT, "--name", "web", "--rule", "app.example.com=http://app:80", "--yes") == 1
    assert fake.writes() == []
    assert "--config-file" in capsys.readouterr().err


def test_tunnel_set_ingress_treats_a_star_hostname_as_a_catch_all(tmp_path):
    star = {"hostname": "*", "service": "http://all:80"}
    named = {"hostname": "app.example.com", "service": "http://app:80"}
    argv = ["tunnel", "set-ingress", *_ACCT, "--name", "web", "--config-file", "c.json", "--yes"]
    for ingress in ([star, _404], [named, star, _404]):
        (tmp_path / "c.json").write_text(json.dumps({"ingress": ingress}))
        fake = _tunnel()
        assert _run(fake, *argv) == 1
        assert fake.writes() == []
    (tmp_path / "c.json").write_text(json.dumps({"ingress": [named, star]}))
    fake = _tunnel()
    assert _run(fake, *argv) == 0
    assert fake.writes() == [("PUT", _CFG, {"config": {"ingress": [named, star]}})]


def test_tunnel_token_prints_the_token_alone(capsys):
    assert _run(_tunnel(), "tunnel", "token", *_ACCT, "--name", "web") == 0
    assert capsys.readouterr().out == "SECRET-TOKEN\n"


def test_tunnel_token_of_an_odd_answer_is_never_echoed(capsys):
    fake = _tunnel()
    fake.routes[("GET", f"{_T}/t1/token")] = {"token": "SECRET-TOKEN"}
    assert _run(fake, "tunnel", "token", *_ACCT, "--name", "web") == 1
    out = capsys.readouterr()
    assert "SECRET-TOKEN" not in out.out + out.err


def test_an_account_id_that_would_change_the_path_is_refused():
    fake = _tunnel()
    with pytest.raises(SystemExit) as exc:
        _run(fake, "tunnel", "list", "--account-id", "a/../b")
    assert exc.value.code == 2
    assert fake.calls == []


# ── Access applications and policies ─────────────────────────────────────

_APPS = "/accounts/acct1/access/apps"
_POLS = "/accounts/acct1/access/policies"
_APP = {"id": "a1", "uid": "a1", "aud": "x", "created_at": "c", "updated_at": "u", "name": "site", "domain": "site.example.com", "type": "self_hosted", "session_duration": "24h", "policies": [{"id": "p0", "reusable": True, "precedence": 1, "name": "base", "decision": "allow"}]}
_POLICY = {"id": "p1", "name": "staff", "decision": "allow", "include": [{"email": {"email": "a@example.com"}}], "exclude": [], "require": [{"login_method": {"id": "idp1"}}], "session_duration": "12h", "app_count": 1, "reusable": True, "created_at": "c"}


def _access(apps: list[dict[str, Any]] | None = None, policies: list[dict[str, Any]] | None = None) -> Fake:
    apps = [_APP] if apps is None else apps
    policies = [_POLICY] if policies is None else policies
    routes: dict[tuple[str, str], Any] = {
        ("GET", _APPS): apps,
        ("POST", _APPS): {"id": "a9"},
        ("GET", _POLS): policies,
        ("POST", _POLS): {"id": "p9"},
    }
    for app in apps:
        routes.update({("GET", f"{_APPS}/{app['id']}"): app, ("PUT", f"{_APPS}/{app['id']}"): {}, ("DELETE", f"{_APPS}/{app['id']}"): {}})
    for pol in policies:
        routes.update({("GET", f"{_POLS}/{pol['id']}"): pol, ("PUT", f"{_POLS}/{pol['id']}"): {}, ("DELETE", f"{_POLS}/{pol['id']}"): {}})
    return Fake(routes)


def test_access_app_create_attaches_reusable_policies_by_name(capsys):
    fake = _access(apps=[])
    assert _run(fake, "access", "app-create", *_ACCT, "--name", "new", "--domain", "new.example.com", "--policy", "staff", "--allowed-idp", "idp1", "--yes") == 0
    assert fake.writes() == [("POST", _APPS, {"name": "new", "domain": "new.example.com", "type": "self_hosted", "session_duration": "24h", "allowed_idps": ["idp1"], "policies": [{"id": "p1", "precedence": 1}]})]
    assert capsys.readouterr().out == "a9\n"


@pytest.mark.parametrize(("name", "domain"), [("site", "other.example.com"), ("other", "site.example.com")])
def test_access_app_create_refuses_a_taken_name_or_domain(name, domain):
    fake = _access()
    assert _run(fake, "access", "app-create", *_ACCT, "--name", name, "--domain", domain, "--yes") == 1
    assert fake.writes() == []


def test_access_app_list_and_show(capsys):
    assert _run(_access(), "access", "app-list", *_ACCT) == 0
    assert capsys.readouterr().out == "a1\tsite.example.com\tsite\n"
    assert _run(_access(), "access", "app-show", *_ACCT, "--name", "site") == 0
    assert json.loads(capsys.readouterr().out)["aud"] == "x"


def test_access_app_attach_policy_appends_a_link_and_keeps_the_app():
    fake = _access()
    assert _run(fake, "access", "app-attach-policy", *_ACCT, "--name", "site", "--policy", "staff", "--yes") == 0
    body = {"name": "site", "domain": "site.example.com", "type": "self_hosted", "session_duration": "24h", "policies": [{"id": "p0", "precedence": 1}, {"id": "p1", "precedence": 2}]}
    assert fake.writes() == [("PUT", f"{_APPS}/a1", body)]


def test_access_app_attach_policy_refuses_an_app_with_its_own_policies():
    fake = _access(apps=[{**_APP, "policies": [{"id": "p0", "reusable": False, "precedence": 1}]}])
    assert _run(fake, "access", "app-attach-policy", *_ACCT, "--name", "site", "--policy", "staff", "--yes") == 1
    assert fake.writes() == []


def test_access_app_attach_policy_takes_a_policy_without_a_reusable_key():
    fake = _access(apps=[{**_APP, "policies": [{"id": "p0", "precedence": 1}]}])
    assert _run(fake, "access", "app-attach-policy", *_ACCT, "--name", "site", "--policy", "staff", "--yes") == 0
    assert fake.writes()[0][2]["policies"] == [{"id": "p0", "precedence": 1}, {"id": "p1", "precedence": 2}]


_SECRETS = {
    "scim_config": {"enabled": True, "authentication": [
        {"scheme": "httpbasic", "user": "scim", "password": "<S3CRET-pw>"},
        {"scheme": "oauthbearertoken", "token": "S3CRET-token"},
        {"scheme": "oauth2", "client_id": "cid", "client_secret": "S3CRET-client"},
    ]},
    "saas_app": {"client_secret": "S3CRET-saas"},
}


@pytest.mark.parametrize("argv", [
    ["app-show"],
    ["app-attach-policy", "--policy", "staff", "--yes"],
    ["app-attach-policy", "--policy", "staff", "--dry-run"],
    ["app-delete", "--yes"],
    ["app-delete", "--dry-run"],
], ids=" ".join)
def test_access_application_secrets_are_masked_wherever_printed(argv, capsys):
    fake = _access(apps=[{**_APP, **_SECRETS}])
    assert _run(fake, "access", *argv, *_ACCT, "--name", "site") == 0
    cap = capsys.readouterr()
    assert "S3CRET" not in cap.out + cap.err
    if argv[0] != "app-attach-policy":
        assert '"client_id": "cid"' in cap.out  # the rest of the application is still printed
    for method, _, body in fake.writes():
        if method == "PUT":  # what is sent back keeps the real values
            assert body["scim_config"] == _SECRETS["scim_config"]


@pytest.mark.parametrize("taken", [
    {"destinations": [{"type": "public", "uri": "New.example.com"}]},
    {"self_hosted_domains": ["new.example.com"]},
], ids=["destinations", "self_hosted_domains"])
def test_access_app_create_refuses_a_domain_taken_in_any_list(taken):
    fake = _access(apps=[{**_APP, **taken}])
    assert _run(fake, "access", "app-create", *_ACCT, "--name", "new", "--domain", "new.example.com", "--yes") == 1
    assert fake.writes() == []


def test_access_policy_update_keeps_the_policy_resolution_account():
    live = {**_POLICY, "policy_resolution_account_id": "acct2", "account_id": "acct1", "updated_at": "u"}
    fake = _access(policies=[live])
    assert _run(fake, "access", "policy-update", *_ACCT, "--name", "staff", "--decision", "deny", "--yes") == 0
    [(_, _, body)] = fake.writes()
    assert body["policy_resolution_account_id"] == "acct2"
    assert not {"id", "account_id", "app_count", "reusable", "created_at", "updated_at"} & body.keys()


def test_access_policy_update_refuses_a_field_it_would_drop(capsys):
    fake = _access(policies=[{**_POLICY, "new_server_setting": True}])
    assert _run(fake, "access", "policy-update", *_ACCT, "--name", "staff", "--decision", "deny", "--yes") == 1
    assert fake.writes() == []
    assert "new_server_setting" in capsys.readouterr().err


def test_access_policy_update_refuses_an_empty_include(tmp_path):
    (tmp_path / "r.json").write_text(json.dumps({"include": []}))
    fake = _access()
    assert _run(fake, "access", "policy-update", *_ACCT, "--name", "staff", "--rules-file", "r.json", "--yes") == 1
    assert fake.writes() == []


def test_access_policy_list(capsys):
    assert _run(_access(), "access", "policy-list", *_ACCT) == 0
    assert capsys.readouterr().out == "p1\tallow\t1\tstaff\n"


def test_access_policy_create_builds_the_rules(tmp_path):
    (tmp_path / "r.json").write_text(json.dumps({"exclude": [{"email": {"email": "x@example.com"}}]}))
    fake = _access(policies=[])
    assert _run(fake, "access", "policy-create", *_ACCT, "--name", "new", "--include-email", "a@example.com", "--require-login-method", "idp1", "--rules-file", "r.json", "--yes") == 0
    assert fake.writes() == [("POST", _POLS, {
        "name": "new",
        "decision": "allow",
        "include": [{"email": {"email": "a@example.com"}}],
        "require": [{"login_method": {"id": "idp1"}}],
        "exclude": [{"email": {"email": "x@example.com"}}],
    })]


def test_access_policy_create_needs_an_include_rule():
    fake = _access(policies=[])
    assert _run(fake, "access", "policy-create", *_ACCT, "--name", "new", "--yes") == 1
    assert fake.writes() == []


def test_access_policy_update_replaces_the_given_rules_and_keeps_the_rest():
    fake = _access()
    assert _run(fake, "access", "policy-update", *_ACCT, "--name", "staff", "--include-email", "b@example.com", "--yes") == 0
    body = {"name": "staff", "decision": "allow", "include": [{"email": {"email": "b@example.com"}}], "exclude": [], "require": [{"login_method": {"id": "idp1"}}], "session_duration": "12h"}
    assert fake.writes() == [("PUT", f"{_POLS}/p1", body)]


@pytest.mark.parametrize(("verb", "name", "path"), [("app-delete", "site", f"{_APPS}/a1"), ("policy-delete", "staff", f"{_POLS}/p1")])
def test_access_delete_removes_the_exact_match(verb, name, path):
    fake = _access()
    assert _run(fake, "access", verb, *_ACCT, "--name", name, "--yes") == 0
    assert fake.writes() == [("DELETE", path, None)]


@pytest.mark.parametrize(("verb", "name"), [("app-delete", "site"), ("policy-delete", "staff")])
@pytest.mark.parametrize("case", ["inexact", "ambiguous"])
def test_access_delete_refuses_inexact_and_ambiguous_names(verb, name, case):
    def rows(base):
        if case == "inexact":
            return [{**base, "name": base["name"].upper()}, {**base, "id": "z", "name": base["name"] + "-2"}]
        return [base, {**base, "id": "z"}]

    fake = _access(apps=rows(_APP), policies=rows(_POLICY))
    assert _run(fake, "access", verb, *_ACCT, "--name", name, "--yes") == 1
    assert fake.writes() == []


_ACCESS_WRITES = [
    ["app-create", "--name", "new", "--domain", "new.example.com"],
    ["app-attach-policy", "--name", "site", "--policy", "staff"],
    ["app-delete", "--name", "site"],
    ["policy-create", "--name", "new", "--include-email", "a@example.com"],
    ["policy-update", "--name", "staff", "--decision", "deny"],
    ["policy-delete", "--name", "staff"],
]


@pytest.mark.parametrize("argv", _ACCESS_WRITES, ids=lambda a: a[0])
@pytest.mark.parametrize(("flags", "rc"), [([], 2), (["--dry-run"], 0)])
def test_access_writes_nothing_without_yes_or_under_dry_run(argv, flags, rc):
    fake = _access()
    assert _run(fake, "access", *argv, *_ACCT, *flags) == rc
    assert fake.writes() == []


# ── DNS records──────────────────────────────────────────────────────────

_DNS = "/zones/zone1/dns_records"


def _rec(rid: str, rtype: str, content: str, name: str = "app.example.com") -> dict[str, Any]:
    return {"id": rid, "type": rtype, "name": name, "content": content, "proxied": True, "ttl": 1}


def _dns(*records: dict[str, Any]) -> Fake:
    routes: dict[tuple[str, str], Any] = {("GET", _DNS): list(records), ("POST", _DNS): {"id": "new1"}}
    for r in records:
        routes.update({("PATCH", f"{_DNS}/{r['id']}"): {}, ("DELETE", f"{_DNS}/{r['id']}"): {}})
    return Fake(routes)


@pytest.mark.parametrize(("rtype", "content"), [("A", "192.0.2.1"), ("AAAA", "2001:db8::1")])
def test_dns_create_address_records(rtype, content):
    fake = _dns()
    assert _run(fake, "dns", "create", "--fqdn", "app.example.com", "--type", rtype, "--target", content, "--no-proxied", "--ttl", "300", "--yes") == 0
    assert fake.writes() == [("POST", _DNS, {"type": rtype, "name": "app.example.com", "content": content, "proxied": False, "ttl": 300})]


def test_dns_update_patches_only_what_was_asked():
    fake = _dns(_rec("r1", "A", "192.0.2.1"))
    assert _run(fake, "dns", "update", "--fqdn", "app.example.com", "--type", "A", "--target", "192.0.2.2", "--comment", "moved", "--yes") == 0
    assert fake.writes() == [("PATCH", f"{_DNS}/r1", {"content": "192.0.2.2", "comment": "moved"})]


def test_dns_update_picks_one_record_by_content():
    fake = _dns(_rec("r1", "A", "192.0.2.1"), _rec("r2", "A", "192.0.2.2"))
    argv = ["dns", "update", "--fqdn", "app.example.com", "--type", "A", "--no-proxied", "--yes"]
    assert _run(fake, *argv) == 1
    assert fake.writes() == []
    assert _run(fake, *argv, "--content", "192.0.2.2") == 0
    assert fake.writes() == [("PATCH", f"{_DNS}/r2", {"proxied": False})]


def test_dns_update_with_nothing_to_change_is_a_usage_error():
    fake = _dns(_rec("r1", "A", "192.0.2.1"))
    assert _run(fake, "dns", "update", "--fqdn", "app.example.com", "--type", "A", "--yes") == 2
    assert fake.writes() == []


def test_dns_delete_a_record_that_is_not_a_cname():
    fake = _dns(_rec("r1", "AAAA", "2001:db8::1"))
    assert _run(fake, "dns", "delete", "--fqdn", "app.example.com", "--type", "AAAA", "--yes") == 0
    assert fake.writes() == [("DELETE", f"{_DNS}/r1", None)]


@pytest.mark.parametrize("records", [
    [_rec("r1", "A", "192.0.2.1"), _rec("r2", "A", "192.0.2.2")],
    [_rec("r1", "A", "192.0.2.1", name="other.example.com")],
    [_rec("r1", "TXT", "192.0.2.1")],
])
def test_dns_delete_refuses_several_matches_and_inexact_records(records):
    fake = _dns(*records)
    assert _run(fake, "dns", "delete", "--fqdn", "app.example.com", "--type", "A", "--yes") == 1
    assert fake.writes() == []


@pytest.mark.parametrize("argv", [["delete"], ["update", "--target", "192.0.2.9"]], ids=lambda a: a[0])
@pytest.mark.parametrize(("flags", "rc"), [([], 2), (["--dry-run"], 0)])
def test_dns_writes_nothing_without_yes_or_under_dry_run(argv, flags, rc):
    fake = _dns(_rec("r1", "A", "192.0.2.1"))
    assert _run(fake, "dns", *argv, "--fqdn", "app.example.com", "--type", "A", *flags) == rc
    assert fake.writes() == []


@pytest.mark.parametrize("argv", [["delete"], ["update", "--target", "192.0.2.9"]], ids=lambda a: a[0])
def test_dns_record_match_sees_a_duplicate_on_the_second_page(argv):
    pages = {"1": _rec("r1", "A", "192.0.2.1"), "2": _rec("r2", "A", "192.0.2.2")}

    def listing(_body, query):
        page = query.get("page", "1")
        return Envelope(success=True, result=[pages[page]], result_info={"page": int(page), "total_pages": 2})

    fake = _dns(*pages.values())
    fake.routes[("GET", _DNS)] = listing
    assert _run(fake, "dns", *argv, "--fqdn", "app.example.com", "--type", "A", "--yes") == 1
    assert fake.writes() == []


# ── account-owned tokens─────────────────────────────────────────────────


def test_token_verify_of_an_account_token_uses_the_account_endpoint(capsys):
    fake = Fake({("GET", "/accounts/acct1/tokens/verify"): {"id": "k1", "status": "active"}})
    assert _run(fake, "token", "verify", *_ACCT) == 0
    assert "status=active" in capsys.readouterr().out


def test_token_verify_points_an_account_token_at_the_account_id(capsys):
    def refuse(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 401, "Unauthorized", {}, None)  # type: ignore[arg-type]

    with patch("urllib.request.urlopen", refuse):
        assert cft(["token", "verify", "--token", "cfat_fake"]) == 1
    err = capsys.readouterr().err
    assert "--account-id" in err
    assert "cfat_fake" not in err


def test_certmanager_preflight_checks_an_account_token_against_its_account(capsys):
    fake = Fake({
        ("GET", "/accounts/acct1/tokens/verify"): {"id": "k1", "status": "active"},
        ("GET", "/accounts/acct1/tokens/k1"): {"policies": [{"permission_groups": [{"name": "DNS Write"}]}]},
        ("GET", _DNS): [],
    })
    assert _run(fake, "certmanager", "preflight", "--fqdn", "example.com", *_ACCT, "--json") == 0
    assert json.loads(capsys.readouterr().out)["overall"] == "PASS"


# ── per-hostname AOP stale bindings ──────────────────────────────────────

_AOP = "/zones/zone1/origin_tls_client_auth/hostnames"
_NEW_PEM = "-----BEGIN CERTIFICATE-----\nNEW\n-----END CERTIFICATE-----\n"


class Aop:
    """A zone with our new cert, our old one, and a closed hostname still bound to the old one."""

    def __init__(self, *, new_status: str = "active", void_works: bool = True) -> None:
        self.new_status = new_status
        self.void_works = void_works
        self.binding: dict[str, dict[str, Any]] = {
            "a.example.com": {"cert_id": "old", "enabled": True},
            "closed.example.com": {"cert_id": "old", "enabled": True},
            "other.example.com": {"cert_id": "elsewhere", "enabled": True},
        }
        certs = [
            {"id": "new", "certificate": _NEW_PEM},
            {"id": "old", "certificate": "OLD-PEM"},
        ]
        routes: dict[tuple[str, str], Any] = {
            ("GET", "/zones/zone1"): {"name": "example.com"},
            ("GET", f"{_AOP}/certificates"): certs,
            ("GET", "/zones/zone1/origin_tls_client_auth/settings"): {"enabled": True},
            ("PUT", _AOP): self._put,
            ("DELETE", f"{_AOP}/certificates/old"): {},
        }
        for host in self.binding:
            routes[("GET", f"{_AOP}/{host}")] = lambda _b, _q, h=host: {
                "hostname": h, "status": "active", "cert_status": self.new_status, **self.binding[h],
            }
        self.fake = Fake(routes)

    def _put(self, body, _query):
        for entry in body["config"]:
            if entry["enabled"] is not None or self.void_works:
                self.binding[entry["hostname"]] = {"cert_id": entry["cert_id"], "enabled": entry["enabled"]}
        return []


def _aop(aop: Aop, tmp_path, verb: str, *flags: str) -> int:
    (tmp_path / "c.pem").write_text(_NEW_PEM)
    (tmp_path / "k.pem").write_text("KEY")
    argv = ["tls", verb, "--fqdn", "example.com", "--expected-zone", "example.com", "--cert-file", "c.pem", "--hostname", "a.example.com", *flags]
    if verb == "apply":
        argv += ["--key-file", "k.pem"]
    with patch.object(origin_tls, "cert_subject_cn", lambda _pem: "example.com origin pull"):
        return _run(aop.fake, *argv)


_SCAN = ["--scan-hostname", "Closed.example.com", "--scan-hostname", "other.example.com", "--scan-hostname", "a.example.com"]


def _digest(aop: Aop, tmp_path, capsys, *flags: str) -> dict[str, Any]:
    assert _aop(aop, tmp_path, "plan", *flags) == 0
    return json.loads(capsys.readouterr().out)


def test_tls_plan_lists_stale_bindings_of_scanned_hostnames(tmp_path, capsys):
    aop = Aop()
    plan = _digest(aop, tmp_path, capsys, *_SCAN)["plan"]
    assert plan["unbinds"] == [{"hostname": "closed.example.com", "cert_id": "old"}]
    assert aop.fake.writes() == []
    assert "unbinds" not in _digest(Aop(), tmp_path, capsys)["plan"]


def test_tls_plan_digest_binds_the_bindings_found_not_the_names_read(tmp_path, capsys):
    aop = Aop()
    some = _digest(aop, tmp_path, capsys, "--scan-hostname", "closed.example.com")
    more = _digest(aop, tmp_path, capsys, *_SCAN)
    assert some["plan_sha256"] == more["plan_sha256"]
    assert some["plan_sha256"] != _digest(aop, tmp_path, capsys)["plan_sha256"]


def test_tls_apply_voids_the_stale_binding_before_deleting_the_certificate(tmp_path, capsys):
    aop = Aop()
    sha = _digest(aop, tmp_path, capsys, *_SCAN)["plan_sha256"]
    assert _aop(aop, tmp_path, "apply", *_SCAN, "--plan-sha256", sha) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["unbound"] == [{"hostname": "closed.example.com", "cert_id": "old"}]
    assert result["removed"] == ["old"]
    assert aop.binding["closed.example.com"]["enabled"] is None
    assert aop.binding["other.example.com"] == {"cert_id": "elsewhere", "enabled": True}
    assert [c[0] for c in aop.fake.writes()] == ["PUT", "PUT", "DELETE"]


def test_tls_apply_void_put_resends_the_other_scanned_bindings(tmp_path, capsys):
    """As if a void PUT replaced the whole list: what it does not re-send is lost."""
    aop = Aop()
    aop.binding["second.example.com"] = {"cert_id": "old2", "enabled": True}
    aop.binding["off.example.com"] = {"cert_id": "elsewhere", "enabled": False}
    aop.fake.routes[("GET", f"{_AOP}/certificates")].append({"id": "old2", "certificate": "OLD2-PEM"})
    aop.fake.routes[("DELETE", f"{_AOP}/certificates/old2")] = {}
    for host in ("second.example.com", "off.example.com"):
        aop.fake.routes[("GET", f"{_AOP}/{host}")] = lambda _b, _q, h=host: {
            "hostname": h, **aop.binding.get(h, {}),
        }

    def replacing(body, query):
        if any(entry["enabled"] is None for entry in body["config"]):
            aop.binding.update({host: {} for host in aop.binding})
        return aop._put(body, query)

    aop.fake.routes[("PUT", _AOP)] = replacing
    scan = [*_SCAN, "--scan-hostname", "second.example.com", "--scan-hostname", "off.example.com"]
    sha = _digest(aop, tmp_path, capsys, *scan)["plan_sha256"]
    assert _aop(aop, tmp_path, "apply", *scan, "--plan-sha256", sha) == 0
    assert json.loads(capsys.readouterr().out)["removed"] == ["old", "old2"]
    assert aop.binding["a.example.com"] == {"cert_id": "new", "enabled": True}
    assert aop.binding["other.example.com"] == {"cert_id": "elsewhere", "enabled": True}
    assert aop.binding["off.example.com"] == {"cert_id": "elsewhere", "enabled": False}
    for host in ("closed.example.com", "second.example.com"):  # never bound again
        assert aop.binding.get(host, {}).get("enabled") is None


@pytest.mark.parametrize("aop", [{"void_works": False}, {"new_status": "pending_deployment"}], ids=["still-bound", "deploying"])
def test_tls_apply_keeps_a_certificate_that_is_bound_or_still_needed(aop, tmp_path, capsys):
    zone = Aop(**aop)
    sha = _digest(zone, tmp_path, capsys, *_SCAN)["plan_sha256"]
    assert _aop(zone, tmp_path, "apply", *_SCAN, "--plan-sha256", sha) == 0
    assert json.loads(capsys.readouterr().out)["removed"] == []
    assert [c for c in zone.fake.writes() if c[0] == "DELETE"] == []
    if "new_status" in aop:  # nothing is voided until the old certificate can go
        assert zone.binding["closed.example.com"]["enabled"] is True


def test_tls_apply_with_scan_writes_nothing_under_dry_run(tmp_path, capsys):
    aop = Aop()
    shown = _digest(aop, tmp_path, capsys, *_SCAN)
    sha = shown["plan_sha256"]
    assert _aop(aop, tmp_path, "apply", *_SCAN, "--plan-sha256", sha, "--dry-run") == 0
    assert aop.fake.writes() == []
    # It says what a real run would change, not only which digest was approved.
    assert json.loads(capsys.readouterr().out) == {"dry_run": True, **shown}


def test_tls_reports_a_scanned_hostname_bound_to_a_certificate_being_deleted(tmp_path, capsys):
    aop = Aop()
    aop.fake.routes[("GET", f"{_AOP}/certificates")][1]["status"] = "pending_deletion"
    assert _aop(aop, tmp_path, "plan", *_SCAN) == 0
    out = capsys.readouterr()
    plan = json.loads(out.out)["plan"]
    assert plan["bound_to_deleting"] == [{"hostname": "closed.example.com", "cert_id": "old"}]
    assert "closed.example.com is still bound" in out.err
    assert "a.example.com is still bound" not in out.err  # a listed host is bound again by apply
    assert aop.fake.writes() == []
    # A report only: apply writes what it would have written without the scan.
    assert json.loads(out.out)["plan_sha256"] == _digest(aop, tmp_path, capsys)["plan_sha256"]


def test_tls_apply_is_not_stopped_by_a_scan_host_it_only_reports_on(tmp_path, capsys):
    aop = Aop()
    aop.fake.routes[("GET", f"{_AOP}/certificates")][1]["status"] = "pending_deletion"
    aop.fake.routes[("GET", f"{_AOP}/other.example.com")] = Envelope(success=False, errors=[{"message": "nope"}])
    assert _aop(aop, tmp_path, "plan", *_SCAN) == 0
    out = capsys.readouterr()
    assert "could not read other.example.com" in out.err
    shown = json.loads(out.out)
    # The hosts that can be read are still reported.
    assert shown["plan"]["bound_to_deleting"] == [{"hostname": "closed.example.com", "cert_id": "old"}]
    assert _aop(aop, tmp_path, "apply", *_SCAN, "--plan-sha256", shown["plan_sha256"]) == 0
    assert aop.binding["a.example.com"] == {"cert_id": "new", "enabled": True}
