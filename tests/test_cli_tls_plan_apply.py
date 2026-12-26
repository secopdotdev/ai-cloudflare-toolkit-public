# ruff: noqa: S101, SLF001, E501, ANN001, ANN002, ANN003, ANN201, ANN202, ANN204, ANN401
# pyright: basic
"""`cft tls plan|apply|status`: per-hostname Authenticated Origin Pulls against a fake zone."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from cloudflare_toolkit import origin_tls
from cloudflare_toolkit.cli import main
from cloudflare_toolkit.cli import tls as cli_tls


def _write_env(tmp_path: Path, body: str) -> Path:
    p = tmp_path / ".env"
    p.write_text(body, encoding="utf-8")
    return p


def test_token_stdin_intake_kept(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """Toolkit-only behaviour retained: --token-stdin keeps the token off argv."""
    import io
    import sys

    monkeypatch.setattr(sys, "stdin", io.StringIO("stdin-tok\n"))
    seen: list[str] = []
    monkeypatch.setattr(cli_tls, "resolve_zone_id", lambda t, _f: seen.append(t) or "zX")
    monkeypatch.setattr(cli_tls, "list_client_certs", lambda _t, _z: [])
    monkeypatch.setattr(cli_tls, "api_get", lambda _t, _p: {"result": {"enabled": False}})
    rc = main(["tls", "status", "--fqdn", "example.com", "--token-stdin"])
    assert rc == 0 and seen == ["stdin-tok"]


# ── --plan / --apply --plan-sha256 (per-hostname mode) ────────────────────────
class _Zone:
    """In-memory fake of the Cloudflare calls `cft tls plan|apply` makes."""

    def __init__(self, foreign: bool = False) -> None:
        self.name = "example.org"
        self.certs: list[dict] = [{"id": "old1", "certificate": "OLD-PEM"}]
        if foreign:  # a foreign cert on the zone: plan lists it, apply refuses
            self.certs.append({"id": "foreign1", "certificate": "FOREIGN-PEM"})
        self.cn = {"OLD-PEM": "example.org origin pull", "FOREIGN-PEM": "someone else"}
        self.hosts: dict[str, dict] = {"a.example.org": {}, "b.example.org": {}}
        self.calls: list[tuple] = []
        self.aop = False
        self.cert_status: str | None = "active"  # Cloudflare's status for a new association

    def install(self, mp) -> None:
        # The plan/apply/status logic lives in cloudflare_toolkit.origin_tls, so the fakes
        # are installed there.
        m = origin_tls
        mp.setattr(m, "resolve_zone_id", lambda _t, _f: "z1")
        mp.setattr(m, "zone_name", lambda _t, _z: self.name)
        mp.setattr(m, "list_hostname_certs", lambda _t, _z: [dict(c) for c in self.certs])
        mp.setattr(m, "cert_subject_cn", lambda pem: self.cn.get(pem, "NEW-CN"))
        mp.setattr(m, "get_aop_enabled", lambda _t, _z: self.aop)

        def _upload(_t, _z, cert, key):
            self.calls.append(("upload",))
            self.certs.append({"id": "new1", "certificate": cert})
            return "new1"

        def _assoc(_t, _z, cert_id, hs, *, enabled, existing):
            self.calls.append(("assoc", cert_id, tuple(hs), enabled, dict(existing)))
            for h in hs:
                self.hosts[h] = {"hostname": h, "cert_id": cert_id, "enabled": enabled}
                self.hosts[h]["status"] = "active"
                if self.cert_status is not None:
                    self.hosts[h]["cert_status"] = self.cert_status
            return []

        def _delete(_t, _z, cid):
            self.calls.append(("delete", cid))

        mp.setattr(m, "upload_hostname_cert", _upload)
        mp.setattr(m, "set_hostname_associations", _assoc)
        mp.setattr(m, "delete_hostname_cert", _delete)

        orig = self.hosts

        def _verify_get(_t, _z, hs):
            if any(c[0] == "assoc" for c in self.calls):
                self.calls.append(("verify",))
            return {h: dict(orig[h]) for h in hs}

        mp.setattr(m, "get_hostname_config", _verify_get)


_HOSTS = ["a.example.org", "b.example.org"]


def _plan(zone: _Zone, expected: str | None = "example.org") -> dict:
    return origin_tls.build_plan("tok", "example.org", "NEW-PEM", _HOSTS, expected)


def _argv(tmp_path: Path, verb: str, *extra: str) -> list[str]:
    cert = tmp_path / "c.pem"
    cert.write_text("NEW-PEM", encoding="utf-8")
    key = tmp_path / "k.pem"
    key.write_text("KEY", encoding="utf-8")
    env = tmp_path / ".env"
    if not env.exists():
        env.write_text("", encoding="utf-8")
    key_args = ["--key-file", str(key)] if verb == "apply" else []
    return [
        "tls", verb,
        "--store", "env", "--env-path", str(env), "--token", "tok", "--fqdn", "example.org",
        "--cert-file", str(cert), *key_args,
        "--hostname", "a.example.org", "--hostname", "b.example.org",
        "--expected-zone", "example.org", *extra,
    ]  # fmt: skip


def test_build_plan_shape(monkeypatch) -> None:
    zone = _Zone(foreign=True)
    zone.install(monkeypatch)
    plan = _plan(zone)
    assert plan["mode"] == "per-hostname"
    assert plan["zone_id"] == "z1" and plan["zone_name"] == "example.org"
    assert plan["uploads"] == ["example.org origin pull"]
    assert plan["conflicts"] == []
    assert len(plan["target_cert_sha256"]) == 64
    assert plan["deletes"] == ["old1"]
    assert plan["foreign"] == ["foreign1"]
    assert plan["zone_aop"] is False
    assert {c["id"]: c["ours"] for c in plan["certs"]} == {"old1": True, "foreign1": False}
    assert not zone.calls


def test_plan_names_why_apply_will_refuse_when_foreign_certs_exist(monkeypatch, tmp_path, capsys) -> None:
    zone = _Zone(foreign=True)
    zone.install(monkeypatch)
    plan = _plan(zone)
    assert "foreign1" in plan["apply_blocked"]
    clean = _Zone()
    clean.install(monkeypatch)
    assert _plan(clean)["apply_blocked"] is None
    zone.install(monkeypatch)
    assert main(_argv(tmp_path, "plan")) == 0
    cap = capsys.readouterr()
    assert json.loads(cap.out)["plan"]["apply_blocked"]
    assert "--apply will refuse" in cap.err


def test_apply_refused_while_foreign_certs_exist_even_when_approved(monkeypatch, tmp_path, capsys) -> None:
    zone = _Zone(foreign=True)
    zone.install(monkeypatch)
    digest = origin_tls.plan_digest(_plan(zone))
    zone.calls.clear()
    rc = main(_argv(tmp_path, "apply", "--plan-sha256", digest))
    assert rc == 1
    assert zone.calls == []  # zero writes, not even the upload
    assert "REFUSED" in capsys.readouterr().err
    assert zone.certs[-1]["id"] == "foreign1"


def test_plan_cert_rows_sorted_so_api_order_cannot_stale_an_approval(monkeypatch) -> None:
    zone = _Zone(foreign=True)
    zone.install(monkeypatch)
    d1 = origin_tls.plan_digest(_plan(zone))
    zone.certs.reverse()
    plan = _plan(zone)
    assert [r["id"] for r in plan["certs"]] == ["foreign1", "old1"]
    assert origin_tls.plan_digest(plan) == d1


def test_plan_makes_no_write(monkeypatch, tmp_path, capsys) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    assert main(_argv(tmp_path, "plan")) == 0
    assert zone.calls == []
    out = capsys.readouterr().out
    assert "plan_sha256" in out


def test_digest_stable_across_key_order() -> None:
    a = {"x": 1, "y": [1, 2], "z": {"p": 1, "q": 2}}
    b = {"z": {"q": 2, "p": 1}, "y": [1, 2], "x": 1}
    assert origin_tls.plan_digest(a) == origin_tls.plan_digest(b)
    assert len(origin_tls.plan_digest(a)) == 64
    assert origin_tls.plan_digest(a) != origin_tls.plan_digest({"x": 2})


def test_apply_wrong_digest_exits_3_no_write(monkeypatch, tmp_path) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    rc = main(_argv(tmp_path, "apply", "--plan-sha256", "0" * 64))
    assert rc == 3
    assert zone.calls == []


def test_apply_without_any_digest_exits_3(monkeypatch, tmp_path) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    assert main(_argv(tmp_path, "apply")) == 3
    assert zone.calls == []


def test_apply_drift_exits_3(monkeypatch, tmp_path) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    digest = origin_tls.plan_digest(_plan(zone))
    zone.certs.append({"id": "drift9", "certificate": "OLD-PEM"})
    rc = main(_argv(tmp_path, "apply", "--plan-sha256", digest))
    assert rc == 3
    assert zone.calls == []


def test_zone_mismatch_exits_1(monkeypatch, tmp_path) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    digest = origin_tls.plan_digest(_plan(zone))
    zone.name = "other.example"
    assert main(_argv(tmp_path, "apply", "--plan-sha256", digest)) == 1
    assert main(_argv(tmp_path, "plan")) == 1
    assert zone.calls == []


def test_apply_order_upload_associate_verify_delete(monkeypatch, tmp_path) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    digest = origin_tls.plan_digest(_plan(zone))
    zone.calls.clear()
    assert main(_argv(tmp_path, "apply", "--plan-sha256", digest)) == 0
    kinds = [c[0] for c in zone.calls]
    assert kinds == ["upload", "assoc", "verify", "delete"]
    assert zone.calls[-1] == ("delete", "old1")
    assert "foreign1" not in [c[1] for c in zone.calls if c[0] == "delete"]
    # existing passed to the merge contains only entries with a cert_id (none here)
    assert zone.calls[1][4] == {}


@pytest.mark.parametrize("status", ["pending_deployment", "initializing", None])
def test_apply_keeps_old_hostname_cert_until_the_new_one_is_active(
    status, monkeypatch, tmp_path, capsys
) -> None:
    zone = _Zone()
    zone.cert_status = status
    zone.install(monkeypatch)
    digest = origin_tls.plan_digest(_plan(zone))
    zone.calls.clear()
    capsys.readouterr()
    assert main(_argv(tmp_path, "apply", "--plan-sha256", digest)) == 0
    assert [c[0] for c in zone.calls] == ["upload", "assoc", "verify"]
    cap = capsys.readouterr()
    out = json.loads(cap.out)
    assert out["removed"] == [] and out["kept_pending_activation"] == ["old1"]
    assert "old1" in cap.err

    # Once Cloudflare reports it active, a fresh plan and apply removes the old cert.
    for entry in zone.hosts.values():
        entry["cert_status"] = "active"
    zone.cert_status = "active"
    digest = origin_tls.plan_digest(_plan(zone))
    zone.calls.clear()
    assert main(_argv(tmp_path, "apply", "--plan-sha256", digest)) == 0
    assert zone.calls[-1] == ("delete", "old1")


def test_apply_keeps_old_cert_when_hostname_status_is_missing(monkeypatch, tmp_path, capsys) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    get_config = origin_tls.get_hostname_config
    monkeypatch.setattr(
        origin_tls,
        "get_hostname_config",
        lambda *a: {h: {k: v for k, v in e.items() if k != "status"} for h, e in get_config(*a).items()},
    )
    digest = origin_tls.plan_digest(_plan(zone))
    capsys.readouterr()
    assert main(_argv(tmp_path, "apply", "--plan-sha256", digest)) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["removed"] == [] and out["kept_pending_activation"] == ["old1"]


def test_assoc_existing_only_entries_with_cert_id(monkeypatch, tmp_path) -> None:
    zone = _Zone()
    zone.hosts = {
        "a.example.org": {"hostname": "a.example.org", "cert_id": "old1", "enabled": True},
        "b.example.org": {},
    }
    zone.install(monkeypatch)
    digest = origin_tls.plan_digest(_plan(zone))
    zone.calls.clear()
    assert main(_argv(tmp_path, "apply", "--plan-sha256", digest)) == 0
    existing = next(c for c in zone.calls if c[0] == "assoc")[4]
    assert list(existing) == ["a.example.org"]


def test_verify_failure_skips_deletes(monkeypatch, tmp_path) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    digest = origin_tls.plan_digest(_plan(zone))
    monkeypatch.setattr(
        origin_tls, "set_hostname_associations", lambda *a, **k: zone.calls.append(("assoc",))
    )
    zone.calls.clear()
    assert main(_argv(tmp_path, "apply", "--plan-sha256", digest)) == 1
    assert ("delete", "old1") not in zone.calls


def test_env_approval_applies_then_clears(monkeypatch, tmp_path) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    digest = origin_tls.plan_digest(_plan(zone))
    env = tmp_path / ".env"
    env.write_text(f"CLOUDFLARE_AOP_APPROVED_PLAN={digest}\nOTHER=1\n", encoding="utf-8")
    assert main(_argv(tmp_path, "apply")) == 0
    text = env.read_text(encoding="utf-8")
    assert "CLOUDFLARE_AOP_APPROVED_PLAN=\n" in text and "OTHER=1" in text
    assert digest not in text


def test_env_approval_mismatch_exits_3_key_kept(monkeypatch, tmp_path) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    env = tmp_path / ".env"
    env.write_text("CLOUDFLARE_AOP_APPROVED_PLAN=deadbeef\n", encoding="utf-8")
    assert main(_argv(tmp_path, "apply")) == 3
    assert "deadbeef" in env.read_text(encoding="utf-8")
    assert zone.calls == []


def test_custom_approval_env_key(monkeypatch, tmp_path) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    digest = origin_tls.plan_digest(_plan(zone))
    env = tmp_path / ".env"
    env.write_text(f"MY_KEY={digest}\n", encoding="utf-8")
    assert main(_argv(tmp_path, "apply", "--approval-env-key", "MY_KEY")) == 0
    assert digest not in env.read_text(encoding="utf-8")


def test_foreign_held_hostname_is_conflict_and_apply_refuses(monkeypatch, tmp_path) -> None:
    zone = _Zone()
    zone.hosts["a.example.org"] = {
        "hostname": "a.example.org",
        "cert_id": "foreign1",
        "enabled": True,
    }
    zone.install(monkeypatch)
    plan = _plan(zone)
    assert plan["conflicts"] == [{"hostname": "a.example.org", "cert_id": "foreign1"}]
    digest = origin_tls.plan_digest(plan)
    assert digest != origin_tls.plan_digest({**plan, "conflicts": []})
    zone.calls.clear()
    assert main(_argv(tmp_path, "apply", "--plan-sha256", digest)) == 1
    assert zone.calls == []
    assert zone.hosts["a.example.org"]["cert_id"] == "foreign1"


def test_host_held_by_our_stale_cert_is_not_conflict(monkeypatch) -> None:
    zone = _Zone()
    zone.hosts["a.example.org"] = {
        "hostname": "a.example.org",
        "cert_id": "old1",
        "enabled": True,
    }
    zone.install(monkeypatch)
    assert _plan(zone)["conflicts"] == []


def test_different_pem_changes_digest(monkeypatch) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    a = origin_tls.build_plan("tok", "example.org", "CERT-A", _HOSTS, "example.org")
    b = origin_tls.build_plan("tok", "example.org", "CERT-B", _HOSTS, "example.org")
    assert origin_tls.plan_digest(a) != origin_tls.plan_digest(b)


def test_apply_with_different_pem_than_planned_exits_3(monkeypatch, tmp_path) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    digest = origin_tls.plan_digest(
        origin_tls.build_plan("tok", "example.org", "REVIEWED-PEM", _HOSTS, "example.org")
    )
    zone.calls.clear()
    assert main(_argv(tmp_path, "apply", "--plan-sha256", digest)) == 3
    assert zone.calls == []


def test_hostname_delete_uses_hostname_cert_endpoint(monkeypatch) -> None:
    seen: list[str] = []
    g = origin_tls.delete_hostname_cert.__globals__
    monkeypatch.setitem(g, "api_delete", lambda _t, path: seen.append(path) or {"success": True})
    origin_tls.delete_hostname_cert("tok", "z1", "old1")
    assert seen == ["/zones/z1/origin_tls_client_auth/hostnames/certificates/old1"]


def test_stale_cert_still_referenced_is_kept(monkeypatch, tmp_path) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    digest = origin_tls.plan_digest(_plan(zone))
    real_assoc = origin_tls.set_hostname_associations

    def _assoc(t, z, cid, hs, *, enabled, existing):
        real_assoc(t, z, cid, hs, enabled=enabled, existing=existing)
        zone.hosts["b.example.org"]["cert_id"] = cid  # unchanged target
        return []

    monkeypatch.setattr(origin_tls, "set_hostname_associations", _assoc)
    orig_get = origin_tls.get_hostname_config

    def _get(t, z, hs):
        out = orig_get(t, z, hs)
        if any(c[0] == "assoc" for c in zone.calls):
            out["extra.example.org"] = {"cert_id": "old1", "enabled": True}
        return out

    monkeypatch.setattr(origin_tls, "get_hostname_config", _get)
    zone.calls.clear()
    assert main(_argv(tmp_path, "apply", "--plan-sha256", digest)) == 0
    assert ("delete", "old1") not in zone.calls


def test_dry_run_apply_writes_nothing(monkeypatch, tmp_path) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    digest = origin_tls.plan_digest(_plan(zone))
    zone.calls.clear()
    rc = main(_argv(tmp_path, "apply", "--dry-run", "--plan-sha256", digest))
    assert rc == 0
    assert zone.calls == []


def test_hostnames_deduped_lowercased_empty_rejected(monkeypatch, tmp_path, capsys) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    argv = _argv(tmp_path, "plan", "--hostname", "A.example.org")
    assert main(argv) == 0
    plan = json.loads(capsys.readouterr().out)["plan"]
    assert plan["hostnames"] == ["a.example.org", "b.example.org"]
    assert main(_argv(tmp_path, "plan", "--hostname", "")) == 1


def test_missing_cert_file_exits_1(monkeypatch, tmp_path, capsys) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    argv = _argv(tmp_path, "plan")
    argv[argv.index("--cert-file") + 1] = str(tmp_path / "nope.pem")
    assert main(argv) == 1
    assert "ERROR" in capsys.readouterr().err


def test_apply_stdout_is_pure_json(monkeypatch, tmp_path, capsys) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    digest = origin_tls.plan_digest(_plan(zone))
    env = tmp_path / ".env"
    env.write_text(f"CLOUDFLARE_AOP_APPROVED_PLAN={digest}\n", encoding="utf-8")
    capsys.readouterr()
    assert main(_argv(tmp_path, "apply")) == 0
    json.loads(capsys.readouterr().out)


# ── --status --hostname (per-hostname confirmation) ───────────────────────────
def _status_out(zone: _Zone, monkeypatch, tmp_path, capsys, *extra: str) -> tuple[int, dict]:
    zone.certs = [{"id": "ours1", "certificate": "NEW-PEM"}, {"id": "foreign1", "certificate": "F"}]
    zone.cn = {"NEW-PEM": "example.org origin pull", "F": "someone else"}
    zone.install(monkeypatch)
    env = tmp_path / ".env"
    env.write_text("", encoding="utf-8")
    argv = [
        "tls", "status",
        "--store", "env", "--env-path", str(env), "--token", "tok", "--fqdn", "example.org",
        "--hostname", "a.example.org", "--hostname", "b.example.org",
        "--expected-zone", "example.org", *extra,
    ]  # fmt: skip
    rc = main(argv)
    out = capsys.readouterr().out
    return rc, (json.loads(out) if out.strip() else {})


def _bind(zone: _Zone, host: str, cert_id: str, enabled: bool) -> None:
    zone.hosts[host] = {"hostname": host, "cert_id": cert_id, "enabled": enabled}


def test_status_hostname_all_enabled_ours(monkeypatch, tmp_path, capsys) -> None:
    zone = _Zone()
    _bind(zone, "a.example.org", "ours1", True)
    _bind(zone, "b.example.org", "ours1", True)
    rc, out = _status_out(zone, monkeypatch, tmp_path, capsys)
    assert rc == 0 and out["hostnames_enabled"] is True
    assert zone.calls == []


def test_status_hostname_one_not_enabled(monkeypatch, tmp_path, capsys) -> None:
    zone = _Zone()
    _bind(zone, "a.example.org", "ours1", True)
    _bind(zone, "b.example.org", "ours1", False)
    rc, out = _status_out(zone, monkeypatch, tmp_path, capsys)
    assert rc == 0 and out["hostnames_enabled"] is False


def test_status_hostname_foreign_cert_is_not_enabled(monkeypatch, tmp_path, capsys) -> None:
    zone = _Zone()
    _bind(zone, "a.example.org", "foreign1", True)  # enabled, but bound to a cert that is not ours
    _bind(zone, "b.example.org", "ours1", True)  # correctly bound: A alone decides
    rc, out = _status_out(zone, monkeypatch, tmp_path, capsys)
    assert rc == 0 and out["hostnames_enabled"] is False
    assert out["hostnames"] == {"a.example.org": False, "b.example.org": True}


def test_status_hostname_unassociated_host_is_not_enabled(monkeypatch, tmp_path, capsys) -> None:
    zone = _Zone()
    _bind(zone, "a.example.org", "ours1", True)  # b has no association at all
    rc, out = _status_out(zone, monkeypatch, tmp_path, capsys)
    assert rc == 0 and out["hostnames"] == {"a.example.org": True, "b.example.org": False}
    assert out["hostnames_enabled"] is False


def test_status_hostname_blank_hostname_rejected(monkeypatch, tmp_path, capsys) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    env = tmp_path / ".env"
    env.write_text("", encoding="utf-8")
    rc = main(
        ["tls", "status", "--store", "env", "--env-path", str(env), "--token", "tok",
         "--fqdn", "example.org", "--hostname", "a.example.org", "--hostname", "  ",
         "--expected-zone", "example.org"]
    )  # fmt: skip
    assert rc == 1 and capsys.readouterr().out == ""


def test_status_hostname_zone_mismatch_exits_1(monkeypatch, tmp_path, capsys) -> None:
    zone = _Zone()
    zone.name = "other.test"
    rc, out = _status_out(zone, monkeypatch, tmp_path, capsys)
    assert rc == 1 and out == {}


def test_status_without_hostname_stays_zone_level(monkeypatch, tmp_path) -> None:
    env = _write_env(tmp_path, "CLOUDFLARE_API_TOKEN=t\n")
    called: list[str] = []
    monkeypatch.setattr(cli_tls, "resolve_zone_id", lambda _t, _f: "zoneX")
    monkeypatch.setattr(
        cli_tls, "list_client_certs", lambda _t, _z: called.append("c") or []
    )
    monkeypatch.setattr(cli_tls, "api_get", lambda _t, _p: {"result": {"enabled": True}})
    rc = main(
        ["tls", "status", "--store", "env", "--env-path", str(env), "--fqdn", "example.com"]
    )
    assert rc == 0 and called == ["c"]


def _status_with_cert_file(monkeypatch, tmp_path, capsys, *, use_cert_file: bool) -> dict:
    zone = _Zone()
    zone.certs = [
        {"id": "old1", "certificate": "OLD-PEM"},  # same CN as the target, but an older cert
        {"id": "new1", "certificate": "NEW-PEM"},
    ]
    zone.cn = {"OLD-PEM": "example.org origin pull", "NEW-PEM": "example.org origin pull"}
    _bind(zone, "a.example.org", "old1", True)
    _bind(zone, "b.example.org", "old1", True)
    zone.install(monkeypatch)
    env = tmp_path / ".env"
    env.write_text("", encoding="utf-8")
    cert = tmp_path / "c.pem"
    cert.write_text("NEW-PEM", encoding="utf-8")
    argv = [
        "tls", "status",
        "--store", "env", "--env-path", str(env), "--token", "tok", "--fqdn", "example.org",
        "--hostname", "a.example.org", "--hostname", "b.example.org",
        "--expected-zone", "example.org",
    ]  # fmt: skip
    if use_cert_file:
        argv += ["--cert-file", str(cert)]
    assert main(argv) == 0
    return json.loads(capsys.readouterr().out)


def test_status_cert_file_older_cert_same_cn_is_not_enabled(monkeypatch, tmp_path, capsys) -> None:
    out = _status_with_cert_file(monkeypatch, tmp_path, capsys, use_cert_file=True)
    assert out["hostnames_enabled"] is False


def test_status_without_cert_file_falls_back_to_cn(monkeypatch, tmp_path, capsys) -> None:
    out = _status_with_cert_file(monkeypatch, tmp_path, capsys, use_cert_file=False)
    assert out["hostnames_enabled"] is True


# ── inline-comment approval ───────────────────────────────────────────────────


def _approval_run(monkeypatch, tmp_path, env_text, *extra):
    zone = _Zone()
    zone.install(monkeypatch)
    digest = origin_tls.plan_digest(_plan(zone))
    env = tmp_path / ".env"
    env.write_text(env_text.replace("{D}", digest), encoding="utf-8")
    rc = main(_argv(tmp_path, "apply", *[e.replace("{D}", digest) for e in extra]))
    return rc, env.read_text(encoding="utf-8"), digest, zone


def test_inline_comment_approval_applies_and_clears(monkeypatch, tmp_path) -> None:
    rc, text, digest, _ = _approval_run(
        monkeypatch, tmp_path, "CLOUDFLARE_AOP_APPROVED_PLAN={D}  # approved by the operator\nOTHER=1\n"
    )
    assert rc == 0
    assert "CLOUDFLARE_AOP_APPROVED_PLAN=\n" in text and "OTHER=1" in text
    assert digest not in text


def test_inline_comment_tab_and_quoted_forms(monkeypatch, tmp_path) -> None:
    rc, text, digest, _ = _approval_run(
        monkeypatch, tmp_path, "CLOUDFLARE_AOP_APPROVED_PLAN={D}\t# note\n"
    )
    assert rc == 0 and digest not in text
    rc, text, digest, _ = _approval_run(
        monkeypatch, tmp_path, 'CLOUDFLARE_AOP_APPROVED_PLAN="{D}"  # note\n'
    )
    assert rc == 0 and digest not in text


def test_plan_sha256_with_commented_env_consumes_approval(monkeypatch, tmp_path) -> None:
    rc, text, digest, _ = _approval_run(
        monkeypatch,
        tmp_path,
        "CLOUDFLARE_AOP_APPROVED_PLAN={D}  # note\n",
        "--plan-sha256",
        "{D}",
    )
    assert rc == 0
    assert digest not in text and "CLOUDFLARE_AOP_APPROVED_PLAN=\n" in text


def test_comment_only_mismatch_stays_pending_key_kept(monkeypatch, tmp_path) -> None:
    rc, text, _, zone = _approval_run(
        monkeypatch, tmp_path, "CLOUDFLARE_AOP_APPROVED_PLAN=deadbeef  # {D}\n"
    )
    assert rc == 3 and "deadbeef" in text and zone.calls == []


def test_mismatched_env_value_not_cleared_when_flag_digest_applies(
    monkeypatch, tmp_path
) -> None:
    """Approval cleared only when the env value equals the applied digest."""
    rc, text, _, _ = _approval_run(
        monkeypatch,
        tmp_path,
        "CLOUDFLARE_AOP_APPROVED_PLAN=somethingelse\n",
        "--plan-sha256",
        "{D}",
    )
    assert rc == 0
    assert "CLOUDFLARE_AOP_APPROVED_PLAN=somethingelse" in text


def test_verify_cert_id_mismatch_alone_fails_and_deletes_nothing(monkeypatch, tmp_path) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    digest = origin_tls.plan_digest(_plan(zone))
    real_get = origin_tls.get_hostname_config

    def _get(t, z, hs):
        out = real_get(t, z, hs)
        if any(c[0] == "assoc" for c in zone.calls):
            out = {h: {**e, "cert_id": "other", "enabled": True} for h, e in out.items()}
        return out

    monkeypatch.setattr(origin_tls, "get_hostname_config", _get)
    zone.calls.clear()
    assert main(_argv(tmp_path, "apply", "--plan-sha256", digest)) == 1
    assert ("delete", "old1") not in zone.calls


def test_verify_enabled_false_alone_fails_and_deletes_nothing(monkeypatch, tmp_path) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    digest = origin_tls.plan_digest(_plan(zone))
    real_get = origin_tls.get_hostname_config

    def _get(t, z, hs):
        out = real_get(t, z, hs)
        if any(c[0] == "assoc" for c in zone.calls):
            out = {h: {**e, "enabled": False} for h, e in out.items()}
        return out

    monkeypatch.setattr(origin_tls, "get_hostname_config", _get)
    zone.calls.clear()
    assert main(_argv(tmp_path, "apply", "--plan-sha256", digest)) == 1
    assert ("delete", "old1") not in zone.calls


def test_plan_deletes_never_include_the_target_cert(monkeypatch) -> None:
    zone = _Zone()
    zone.certs.append({"id": "tgt", "certificate": "NEW-PEM"})
    zone.cn["NEW-PEM"] = "example.org origin pull"
    zone.install(monkeypatch)
    plan = _plan(zone)
    assert plan["target_cert_id"] == "tgt"
    assert "tgt" not in plan["deletes"]
    assert plan["deletes"] == ["old1"]


def test_apply_result_reports_kept_referenced(monkeypatch, tmp_path, capsys) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    digest = origin_tls.plan_digest(_plan(zone))
    real_get = origin_tls.get_hostname_config

    def _get(t, z, hs):
        out = real_get(t, z, hs)
        if any(c[0] == "assoc" for c in zone.calls):
            out["extra.example.org"] = {"cert_id": "old1", "enabled": True}
        return out

    monkeypatch.setattr(origin_tls, "get_hostname_config", _get)
    capsys.readouterr()
    assert main(_argv(tmp_path, "apply", "--plan-sha256", digest)) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["kept_referenced"] == ["old1"] and out["removed"] == []


# ── zone-impact operator override: CLOUDFLARE_AOP_ALLOW_FOREIGN_CERTS ──────────────────────
_OVERRIDE_KEY = "CLOUDFLARE_AOP_ALLOW_FOREIGN_CERTS"
_IMPACT_LINE = (
    "ZONE-WIDE IMPACT: foreign origin-pull certificate(s) foreign1 (CN: someone else) exist; "
    "the associations PUT may replace the zone's hostname association list; "
    "override set by operator"
)


@pytest.fixture(autouse=True)
def _no_ambient_override(monkeypatch) -> None:
    monkeypatch.delenv(_OVERRIDE_KEY, raising=False)


def _plan_override(allow: bool, expected: str | None = "example.org") -> dict:
    return origin_tls.build_plan(
        "tok", "example.org", "NEW-PEM", _HOSTS, expected, allow_foreign=allow
    )


def _write_override(tmp_path: Path, value: str) -> None:
    (tmp_path / ".env").write_text(f"{_OVERRIDE_KEY}={value}\n", encoding="utf-8")


def test_refusal_message_names_ids_cn_override_key_and_listing_command(monkeypatch) -> None:
    zone = _Zone(foreign=True)
    zone.install(monkeypatch)
    msg = _plan(zone)["apply_blocked"]
    assert "foreign1" in msg
    assert "CN: someone else" in msg
    assert _OVERRIDE_KEY in msg
    assert "read-only with `cft tls plan` for this zone" in msg
    assert "GET /zones/z1/origin_tls_client_auth/hostnames/certificates" in msg
    assert "old1" not in msg  # ours, not foreign


def test_refusal_message_says_cn_unavailable_rather_than_inventing_one(monkeypatch) -> None:
    zone = _Zone(foreign=True)
    zone.install(monkeypatch)
    zone.cn["FOREIGN-PEM"] = ""  # certificate field absent/unparseable
    msg = _plan(zone)["apply_blocked"]
    assert "foreign1 (CN: unavailable)" in msg


@pytest.mark.parametrize(
    ("value", "expected"),
    [("true", True), ("TRUE", True), (" True ", False), ("1", False), ("yes", False),
     ("false", False), ("", False), ("truee", False), ("on", False)],
)
def test_override_parsing_is_exact_true_only(monkeypatch, tmp_path, value, expected) -> None:
    monkeypatch.setenv(_OVERRIDE_KEY, value)
    assert origin_tls.foreign_override_enabled(None) is expected


def test_override_unset_is_off_and_env_file_is_honoured(monkeypatch, tmp_path) -> None:
    assert origin_tls.foreign_override_enabled(None) is False
    path = tmp_path / ".env"
    _write_override(tmp_path, "true")
    assert origin_tls.foreign_override_enabled(path) is True
    _write_override(tmp_path, "'TRUE'  # operator accepted")
    assert origin_tls.foreign_override_enabled(path) is True
    _write_override(tmp_path, "1")
    assert origin_tls.foreign_override_enabled(path) is False
    # a process value that disagrees with the file never masks it: NOT enabled (strict reader)
    _write_override(tmp_path, "true")
    monkeypatch.setenv(_OVERRIDE_KEY, "false")
    assert origin_tls.foreign_override_enabled(path) is False


def test_default_off_plan_is_unchanged_no_new_keys(monkeypatch) -> None:
    zone = _Zone(foreign=True)
    zone.install(monkeypatch)
    plan = _plan(zone)
    assert "foreign_override" not in plan and "zone_wide_impact" not in plan
    assert plan["apply_blocked"]


def test_override_removes_the_block_and_records_impact(monkeypatch) -> None:
    zone = _Zone(foreign=True)
    zone.install(monkeypatch)
    plan = _plan_override(True)
    assert plan["apply_blocked"] is None
    assert plan["zone_wide_impact"] == _IMPACT_LINE
    assert plan["foreign_override"] is True
    assert plan["foreign"] == ["foreign1"]


def test_plan_prints_exactly_one_impact_line(monkeypatch, tmp_path, capsys) -> None:
    zone = _Zone(foreign=True)
    zone.install(monkeypatch)
    _write_override(tmp_path, "true")
    assert main(_argv(tmp_path, "plan")) == 0
    cap = capsys.readouterr()
    impact = [ln for ln in cap.err.splitlines() if ln.startswith("ZONE-WIDE IMPACT")]
    assert impact == [_IMPACT_LINE]
    assert json.loads(cap.out)["plan"]["zone_wide_impact"] == _IMPACT_LINE  # stdout stays JSON
    assert "--apply will refuse" not in cap.err
    assert json.loads(cap.out)["plan"]["apply_blocked"] is None


def test_override_state_flips_the_digest(monkeypatch) -> None:
    zone = _Zone(foreign=True)
    zone.install(monkeypatch)
    off = origin_tls.plan_digest(_plan_override(False))
    on = origin_tls.plan_digest(_plan_override(True))
    assert off != on


def test_digest_off_does_not_validate_with_override_on(monkeypatch, tmp_path) -> None:
    zone = _Zone(foreign=True)
    zone.install(monkeypatch)
    off = origin_tls.plan_digest(_plan_override(False))
    zone.calls.clear()
    _write_override(tmp_path, "true")
    assert main(_argv(tmp_path, "apply", "--plan-sha256", off)) == 3
    assert zone.calls == []


def test_digest_on_does_not_validate_with_override_off(monkeypatch, tmp_path) -> None:
    zone = _Zone(foreign=True)
    zone.install(monkeypatch)
    on = origin_tls.plan_digest(_plan_override(True))
    zone.calls.clear()
    assert main(_argv(tmp_path, "apply", "--plan-sha256", on)) == 1  # refused
    assert zone.calls == []


def test_no_foreign_with_override_has_no_impact_line_but_digest_binds_flag(
    monkeypatch, tmp_path, capsys
) -> None:
    zone = _Zone()
    zone.install(monkeypatch)
    on = _plan_override(True)
    off = _plan_override(False)
    assert "zone_wide_impact" not in on and on["apply_blocked"] is None
    assert on["foreign_override"] is True and "foreign_override" not in off
    assert origin_tls.plan_digest(on) != origin_tls.plan_digest(off)
    _write_override(tmp_path, "true")
    assert main(_argv(tmp_path, "plan")) == 0
    assert "ZONE-WIDE IMPACT" not in capsys.readouterr().err
    # the override-off digest does not validate once the flag is on, even with nothing foreign
    assert (
        main(
            _argv(tmp_path, "apply", "--plan-sha256", origin_tls.plan_digest(off))
        )
        == 3
    )
    assert zone.calls == []


def test_override_applies_and_never_deletes_a_foreign_cert(monkeypatch, tmp_path, capsys) -> None:
    zone = _Zone(foreign=True)
    zone.install(monkeypatch)
    digest = origin_tls.plan_digest(_plan_override(True))
    zone.calls.clear()
    _write_override(tmp_path, "true")
    rc = main(_argv(tmp_path, "apply", "--plan-sha256", digest))
    assert rc == 0
    kinds = [c[0] for c in zone.calls]
    assert kinds == ["upload", "assoc", "verify", "delete"]
    deleted = [c[1] for c in zone.calls if c[0] == "delete"]
    assert deleted == ["old1"]  # only OUR stale cert
    assert "foreign1" not in deleted
    assert any(c["id"] == "foreign1" for c in zone.certs)  # still present
    err = capsys.readouterr().err
    assert [ln for ln in err.splitlines() if ln.startswith("ZONE-WIDE IMPACT")] == [_IMPACT_LINE]


def test_hostname_conflict_still_refuses_with_override(monkeypatch, tmp_path, capsys) -> None:
    zone = _Zone(foreign=True)
    zone.hosts["a.example.org"] = {
        "hostname": "a.example.org",
        "cert_id": "foreign1",
        "enabled": True,
    }
    zone.install(monkeypatch)
    plan = _plan_override(True)
    assert plan["conflicts"] == [{"hostname": "a.example.org", "cert_id": "foreign1"}]
    assert plan["apply_blocked"] is None
    digest = origin_tls.plan_digest(plan)
    zone.calls.clear()
    _write_override(tmp_path, "true")
    assert main(_argv(tmp_path, "apply", "--plan-sha256", digest)) == 1
    assert zone.calls == []
    assert "hostnames held by foreign certs" in capsys.readouterr().err
    assert zone.hosts["a.example.org"]["cert_id"] == "foreign1"
