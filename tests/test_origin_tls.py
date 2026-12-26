# ruff: noqa: S101, SLF001, E501, ANN001, ANN002, ANN003, ANN201, ANN202, ANN204, ANN401
# pyright: basic
"""Tests for cloudflare_toolkit.origin_tls (zone-level + per-hostname AOP).

All HTTP is monkeypatched: no network, no credential store.

Includes the stale-certificate regression: two simultaneously-active certs cause HTTP 525.
"""
from __future__ import annotations

import io
import json
import urllib.error
from typing import Any
from unittest.mock import patch

import pytest

from cloudflare_toolkit import origin_tls

_CERT = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
_KEY = "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n"


def test_upload_returns_cert_id() -> None:
    with patch("cloudflare_toolkit.origin_tls.api_post",
               return_value={"success": True, "result": {"id": "cert-1"}}) as post:
        cid = origin_tls.upload_client_cert("tok", "zone-1", _CERT, _KEY)
    assert cid == "cert-1"
    post.assert_called_once()
    assert post.call_args.args[1] == "/zones/zone-1/origin_tls_client_auth"


def test_set_aop_enabled_uses_put_settings() -> None:
    with patch("cloudflare_toolkit.origin_tls.api_put",
               return_value={"success": True, "result": {"enabled": True}}) as put:
        assert origin_tls.set_aop_enabled("tok", "zone-1", True) is True
    assert put.call_args.args[1] == "/zones/zone-1/origin_tls_client_auth/settings"
    assert put.call_args.args[2] == {"enabled": True}


def test_get_aop_enabled_reads_settings() -> None:
    with patch("cloudflare_toolkit.origin_tls.api_get",
               return_value={"success": True, "result": {"enabled": True}}) as get:
        assert origin_tls.get_aop_enabled("tok", "zone-1") is True
    assert get.call_args.args[1] == "/zones/zone-1/origin_tls_client_auth/settings"


def test_delete_client_cert_path() -> None:
    with patch("cloudflare_toolkit.origin_tls.api_delete", return_value={"success": True}) as d:
        origin_tls.delete_client_cert("tok", "zone-1", "c9")
    assert d.call_args.args[1] == "/zones/zone-1/origin_tls_client_auth/c9"


def test_api_failure_raises() -> None:
    with patch("cloudflare_toolkit.origin_tls.api_post",
               return_value={"success": False, "errors": [{"message": "bad cert"}]}):
        with pytest.raises(RuntimeError, match="bad cert"):
            origin_tls.upload_client_cert("tok", "zone-1", _CERT, _KEY)


class _FakeZone:
    """Records CF API calls against an in-memory cert list."""

    def __init__(self, certs: list[dict[str, Any]]) -> None:
        self.certs = certs
        for cert in certs:
            cert.setdefault("status", "active")
        self.upload_status: str | None = "active"  # what Cloudflare reports for a new upload
        self.uploaded: list[str] = []
        self.deleted: list[str] = []
        self.enabled: bool | None = None
        self.calls: list[str] = []
        # PEM -> subject CN; default is "ours" (<fqdn> origin pull) for every cert.
        self.subjects: dict[str, str] = {}
        self.enable_fails = False

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(origin_tls, "resolve_zone", lambda _t, _f: ("zone1", "example.com"))
        monkeypatch.setattr(origin_tls, "list_client_certs", lambda _t, _z: list(self.certs))

        def _upload(_t: str, _z: str, cert_pem: str, _k: str) -> str:
            new_id = f"new-{len(self.uploaded)}"
            self.uploaded.append(cert_pem)
            self.calls.append("upload")
            self.certs.append(
                {"id": new_id, "certificate": cert_pem, "status": self.upload_status}
            )
            return new_id

        def _delete(_t: str, _z: str, cert_id: str) -> None:
            self.deleted.append(cert_id)
            self.calls.append("delete")

        def _set(_t: str, _z: str, enabled: bool) -> bool:
            self.calls.append("enable")
            if self.enable_fails:
                raise RuntimeError("Cloudflare AOP settings failed: boom")
            self.enabled = enabled
            return enabled

        def _get(_t: str, _z: str) -> bool:
            self.calls.append("verify")
            return bool(self.enabled)

        monkeypatch.setattr(origin_tls, "get_aop_enabled", _get)
        monkeypatch.setattr(
            origin_tls,
            "cert_subject_cn",
            lambda pem: self.subjects.get(pem, "example.com origin pull"),
        )

        monkeypatch.setattr(origin_tls, "upload_client_cert", _upload)
        monkeypatch.setattr(origin_tls, "delete_client_cert", _delete)
        monkeypatch.setattr(origin_tls, "set_aop_enabled", _set)


def test_stale_cert_deleted_on_upload(monkeypatch: pytest.MonkeyPatch) -> None:
    """A pre-existing non-matching cert is deleted when the target is uploaded."""
    zone = _FakeZone([{"id": "stale-june", "certificate": "OLD-PEM"}])
    zone.install(monkeypatch)
    res = origin_tls.ensure_origin_pull("tok", "example.com", "NEW-PEM", "KEY", enable=True)
    assert res["uploaded"] is True
    assert res["removed"] == ["stale-june"]
    assert zone.deleted == ["stale-june"]
    assert res["enabled"] is True


def test_matching_cert_kept_no_upload_no_delete(monkeypatch: pytest.MonkeyPatch) -> None:
    """When the target already exists alone, nothing is uploaded or deleted."""
    zone = _FakeZone([{"id": "current", "certificate": "NEW-PEM"}])
    zone.install(monkeypatch)
    res = origin_tls.ensure_origin_pull("tok", "example.com", "NEW-PEM", "KEY", enable=True)
    assert res["uploaded"] is False
    assert res["removed"] == []
    assert zone.deleted == []
    assert res["cert_id"] == "current"


def test_target_present_plus_stale_deletes_only_stale(monkeypatch: pytest.MonkeyPatch) -> None:
    """Target already present alongside a stale cert → keep target, delete stale."""
    zone = _FakeZone(
        [
            {"id": "current", "certificate": "NEW-PEM"},
            {"id": "stale", "certificate": "OLD-PEM"},
        ]
    )
    zone.install(monkeypatch)
    res = origin_tls.ensure_origin_pull("tok", "example.com", "NEW-PEM", "KEY", enable=True)
    assert res["uploaded"] is False
    assert res["cert_id"] == "current"
    assert res["removed"] == ["stale"]
    assert zone.deleted == ["stale"]


def test_pem_whitespace_normalized_for_match(monkeypatch: pytest.MonkeyPatch) -> None:
    """PEM identity ignores whitespace differences (no spurious re-upload)."""
    zone = _FakeZone([{"id": "current", "certificate": "NEW\nPEM\n"}])
    zone.install(monkeypatch)
    res = origin_tls.ensure_origin_pull("tok", "example.com", "NEW PEM", "KEY", enable=True)
    assert res["uploaded"] is False
    assert res["cert_id"] == "current"
    assert res["removed"] == []


def test_enable_false_leaves_aop_off_and_deletes_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without enable nothing confirms the new cert serves, so the old one is kept."""
    zone = _FakeZone([{"id": "stale", "certificate": "OLD-PEM"}])
    zone.install(monkeypatch)
    res = origin_tls.ensure_origin_pull("tok", "example.com", "NEW-PEM", "KEY", enable=False)
    assert res["uploaded"] is True
    assert res["removed"] == []
    assert res["kept_stale"] == ["stale"]
    assert res["enabled"] is False
    assert zone.enabled is None
    assert zone.deleted == []
    dry = origin_tls.ensure_origin_pull(
        "tok", "example.com", "NEW-PEM", "KEY", enable=False, dry_run=True
    )
    assert dry["would_remove"] == []


@pytest.mark.parametrize(
    "status",
    [
        "initializing",
        "pending_deployment",
        "deployment_timed_out",
        "pending_deletion",
        "deleted",
        None,
    ],
)
def test_old_cert_kept_until_the_new_one_is_active(
    status: str | None, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    zone = _FakeZone([{"id": "stale", "certificate": "OLD-PEM"}])
    zone.upload_status = status
    zone.install(monkeypatch)
    res = origin_tls.ensure_origin_pull("tok", "example.com", "NEW-PEM", "KEY", enable=True)
    assert zone.deleted == []
    assert res["kept_stale"] == ["stale"]
    assert res["cert_status"] == status
    assert "stale" in capsys.readouterr().err


def test_a_later_run_deletes_once_the_new_cert_is_active(monkeypatch: pytest.MonkeyPatch) -> None:
    zone = _FakeZone([{"id": "stale", "certificate": "OLD-PEM"}])
    zone.upload_status = "pending_deployment"
    zone.install(monkeypatch)
    origin_tls.ensure_origin_pull("tok", "example.com", "NEW-PEM", "KEY", enable=True)
    zone.certs[-1]["status"] = "active"
    res = origin_tls.ensure_origin_pull("tok", "example.com", "NEW-PEM", "KEY", enable=True)
    assert (res["uploaded"], res["removed"], res["kept_stale"]) == (False, ["stale"], [])
    assert zone.deleted == ["stale"]


def test_a_target_stuck_in_deletion_timed_out_says_to_issue_a_new_certificate(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    zone = _FakeZone(
        [
            {"id": "stuck", "certificate": "NEW-PEM", "status": "deletion_timed_out"},
            {"id": "stale", "certificate": "OLD-PEM"},
        ]
    )
    zone.install(monkeypatch)
    res = origin_tls.ensure_origin_pull("tok", "example.com", "NEW-PEM", "KEY", enable=True)
    assert (res["kept_stale"], zone.deleted) == (["stale"], [])
    err = capsys.readouterr().err
    assert "issue a new client certificate" in err
    assert "Run again to remove them" not in err


def test_ensure_origin_pull_enables_before_deleting(monkeypatch: pytest.MonkeyPatch) -> None:
    """Order: upload, enable (verified), and only then delete stale certs."""
    zone = _FakeZone([{"id": "stale", "certificate": "OLD-PEM"}])
    zone.install(monkeypatch)
    origin_tls.ensure_origin_pull("tok", "example.com", "NEW-PEM", "KEY", enable=True)
    assert zone.calls == ["upload", "enable", "verify", "delete"]


def test_foreign_cert_never_deleted(monkeypatch: pytest.MonkeyPatch) -> None:
    """A cert whose CN is not ours is left alone and reported in `foreign`."""
    zone = _FakeZone(
        [
            {"id": "theirs", "certificate": "THEIR-PEM"},
            {"id": "stale", "certificate": "OLD-PEM"},
        ]
    )
    zone.subjects["THEIR-PEM"] = "someone-else origin pull"
    zone.install(monkeypatch)
    res = origin_tls.ensure_origin_pull("tok", "example.com", "NEW-PEM", "KEY", enable=True)
    assert zone.deleted == ["stale"]
    assert res["foreign"] == ["theirs"]
    assert res["removed"] == ["stale"]


def test_stale_ours_deleted_only_after_enable(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stale cert of ours with the target already present: enable precedes delete."""
    zone = _FakeZone(
        [
            {"id": "current", "certificate": "NEW-PEM"},
            {"id": "stale", "certificate": "OLD-PEM"},
        ]
    )
    zone.install(monkeypatch)
    res = origin_tls.ensure_origin_pull("tok", "example.com", "NEW-PEM", "KEY", enable=True)
    assert zone.calls.index("enable") < zone.calls.index("delete")
    assert res["removed"] == ["stale"]
    assert res["enabled"] is True


def test_enable_failure_deletes_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    """If enabling fails, no stale cert is deleted (old cert keeps serving)."""
    zone = _FakeZone([{"id": "stale", "certificate": "OLD-PEM"}])
    zone.enable_fails = True
    zone.install(monkeypatch)
    try:
        origin_tls.ensure_origin_pull("tok", "example.com", "NEW-PEM", "KEY", enable=True)
    except RuntimeError:
        pass
    else:
        raise AssertionError("expected RuntimeError")
    assert zone.deleted == []


# --- certificates pending deletion, and deletes Cloudflare refuses ------------


@pytest.mark.parametrize("status", ["pending_deletion", "deleted"])
def test_a_certificate_already_being_deleted_is_skipped(
    status: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    zone = _FakeZone(
        [
            {"id": "going", "certificate": "OLD-PEM", "status": status},
            {"id": "stale", "certificate": "OLDER-PEM", "status": "active"},
        ]
    )
    zone.install(monkeypatch)
    dry = origin_tls.ensure_origin_pull(
        "tok", "example.com", "NEW-PEM", "KEY", enable=True, dry_run=True
    )
    assert (dry["would_remove"], dry["foreign"]) == (["stale"], [])
    res = origin_tls.ensure_origin_pull("tok", "example.com", "NEW-PEM", "KEY", enable=True)
    assert zone.deleted == res["removed"] == ["stale"]
    assert (res["kept_stale"], res["foreign"]) == ([], [])


def test_a_target_pending_deletion_is_uploaded_again(monkeypatch: pytest.MonkeyPatch) -> None:
    zone = _FakeZone([{"id": "going", "certificate": "NEW-PEM", "status": "pending_deletion"}])
    zone.install(monkeypatch)
    res = origin_tls.ensure_origin_pull("tok", "example.com", "NEW-PEM", "KEY", enable=True)
    assert (res["uploaded"], res["cert_id"]) == (True, "new-0")
    assert zone.deleted == []


def _refusing_delete(code: int, sent: list[str]) -> Any:
    def _delete(_token: str, path: str) -> dict[str, Any]:
        sent.append(path.rsplit("/", 1)[1])
        if not path.endswith("/held"):
            return {"success": True, "errors": []}
        body = {"success": False, "errors": [{"code": code, "message": "refused"}]}
        raise urllib.error.HTTPError(
            path, 400, "Bad Request", {}, io.BytesIO(json.dumps(body).encode())  # type: ignore[arg-type]
        )

    return _delete


def _zone_with_a_held_cert(monkeypatch: pytest.MonkeyPatch, code: int) -> list[str]:
    real_delete = origin_tls.delete_client_cert
    zone = _FakeZone(
        [{"id": "held", "certificate": "OLD-PEM"}, {"id": "stale", "certificate": "OLDER-PEM"}]
    )
    zone.install(monkeypatch)
    monkeypatch.setattr(origin_tls, "delete_client_cert", real_delete)
    sent: list[str] = []
    monkeypatch.setattr(origin_tls, "api_delete", _refusing_delete(code, sent))
    return sent


def test_a_certificate_cloudflare_refuses_to_delete_is_kept(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    sent = _zone_with_a_held_cert(monkeypatch, 1433)
    res = origin_tls.ensure_origin_pull("tok", "example.com", "NEW-PEM", "KEY", enable=True)
    assert sent == ["held", "stale"]
    assert (res["removed"], res["kept_stale"]) == (["stale"], ["held"])
    err = capsys.readouterr().err
    assert "1433" in err and "held" in err and "Run again" not in err


def test_any_other_delete_error_still_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    _zone_with_a_held_cert(monkeypatch, 1000)
    with pytest.raises(urllib.error.HTTPError):
        origin_tls.ensure_origin_pull("tok", "example.com", "NEW-PEM", "KEY", enable=True)


def test_a_refusal_in_a_200_reply_is_also_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        origin_tls,
        "api_delete",
        lambda _t, _p: {"success": False, "errors": [{"code": 1433, "message": "refused"}]},
    )
    with pytest.raises(origin_tls.DeleteRefused):
        origin_tls.delete_client_cert("tok", "zone1", "held")


def _hostname_zone(monkeypatch: pytest.MonkeyPatch, certs: list[dict[str, Any]]) -> list[str]:
    """A fake per-hostname zone holding *certs*; returns the ids a delete was sent for."""
    bound: dict[str, Any] = {}

    def _associate(_t: str, _z: str, cert_id: str, hosts: list[str], **_kw: Any) -> list[Any]:
        for host in hosts:
            bound[host] = {
                "cert_id": cert_id, "enabled": True, "status": "active", "cert_status": "active",
            }
        return []

    monkeypatch.setattr(origin_tls, "resolve_zone_id", lambda _t, _f: "zone1")
    monkeypatch.setattr(origin_tls, "zone_name", lambda _t, _z: "example.com")
    monkeypatch.setattr(origin_tls, "get_aop_enabled", lambda _t, _z: True)
    monkeypatch.setattr(origin_tls, "cert_subject_cn", lambda _p: "example.com origin pull")
    monkeypatch.setattr(origin_tls, "list_hostname_certs", lambda _t, _z: list(certs))
    monkeypatch.setattr(origin_tls, "upload_hostname_cert", lambda *_a: "new")
    monkeypatch.setattr(origin_tls, "set_hostname_associations", _associate)
    monkeypatch.setattr(
        origin_tls,
        "get_hostname_config",
        lambda _t, _z, hosts: {h: bound.get(h, {}) for h in hosts},
    )
    sent: list[str] = []
    monkeypatch.setattr(origin_tls, "api_delete", _refusing_delete(1433, sent))
    return sent


def test_per_hostname_apply_skips_pending_deletion_and_keeps_a_refused_cert(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    sent = _hostname_zone(
        monkeypatch,
        [
            {"id": "going", "certificate": "NEW-PEM", "status": "pending_deletion"},
            {"id": "held", "certificate": "OLD-PEM", "status": "active"},
            {"id": "stale", "certificate": "OLDER-PEM", "status": "active"},
        ],
    )
    plan = origin_tls.build_plan("tok", "example.com", "NEW-PEM", ["a.example.com"], "example.com")
    assert (plan["target_cert_id"], plan["deletes"], plan["foreign"]) == (None, ["held", "stale"], [])
    res = origin_tls.apply_plan("tok", plan, "NEW-PEM", "KEY")
    assert sent == ["held", "stale"]
    assert (res["removed"], res["kept_refused"]) == (["stale"], ["held"])
    assert "1433" in capsys.readouterr().err


# --- per-hostname AOP API ---------------------------------------------------


def _capture_http(monkeypatch: pytest.MonkeyPatch, result: Any = None) -> list[tuple[str, str, Any]]:
    calls: list[tuple[str, str, Any]] = []

    def _resp(extra: Any) -> dict[str, Any]:
        return {"success": True, "errors": [], "result": extra if result is None else result}

    monkeypatch.setattr(
        origin_tls, "api_get", lambda _t, p: calls.append(("GET", p, None)) or _resp([])
    )
    monkeypatch.setattr(
        origin_tls,
        "api_post",
        lambda _t, p, b: calls.append(("POST", p, b)) or _resp({"id": "hc1"}),
    )
    monkeypatch.setattr(
        origin_tls, "api_put", lambda _t, p, b: calls.append(("PUT", p, b)) or _resp([])
    )
    return calls


def test_upload_hostname_cert_body_exact(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _capture_http(monkeypatch)
    assert origin_tls.upload_hostname_cert("t", "z", "CERT", "KEY") == "hc1"
    method, path, body = calls[0]
    assert (method, path) == ("POST", "/zones/z/origin_tls_client_auth/hostnames/certificates")
    assert body == {"certificate": "CERT", "private_key": "KEY"}
    assert set(body) == {"certificate", "private_key"}


def test_list_hostname_certs(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _capture_http(monkeypatch, result=[{"id": "a"}])
    assert origin_tls.list_hostname_certs("t", "z") == [{"id": "a"}]
    assert calls[0][:2] == ("GET", "/zones/z/origin_tls_client_auth/hostnames/certificates")


def test_get_hostname_config_per_host(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _capture_http(monkeypatch, result={"hostname": "x", "cert_id": "c"})
    out = origin_tls.get_hostname_config("t", "z", ["a.example", "b.example"])
    assert [c[1] for c in calls] == [
        "/zones/z/origin_tls_client_auth/hostnames/a.example",
        "/zones/z/origin_tls_client_auth/hostnames/b.example",
    ]
    assert set(out) == {"a.example", "b.example"}


def test_associations_merge_preserves_foreign(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _capture_http(monkeypatch)
    foreign = {"hostname": "other.example", "cert_id": "old", "enabled": True}
    origin_tls.set_hostname_associations(
        "t", "z", "c1", ["a.example"], enabled=True, existing={"other.example": foreign}
    )
    method, path, body = calls[0]
    assert (method, path) == ("PUT", "/zones/z/origin_tls_client_auth/hostnames")
    assert body["config"][0] == foreign
    assert json.dumps(body["config"][0]) == json.dumps(foreign)
    assert body["config"][1] == {"hostname": "a.example", "cert_id": "c1", "enabled": True}
    assert len(body["config"]) == 2


def test_associations_existing_for_our_host_replaced(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _capture_http(monkeypatch)
    stale = {"hostname": "a.example", "cert_id": "old", "enabled": True}
    origin_tls.set_hostname_associations(
        "t", "z", "c1", ["a.example"], enabled=True, existing={"a.example": stale}
    )
    assert calls[0][2]["config"] == [{"hostname": "a.example", "cert_id": "c1", "enabled": True}]


def test_associations_disable_same_cert_id(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _capture_http(monkeypatch)
    origin_tls.set_hostname_associations("t", "z", "c1", ["a.example"], enabled=False, existing={})
    assert calls[0][2]["config"] == [{"hostname": "a.example", "cert_id": "c1", "enabled": False}]


def test_associations_chunked_at_100(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _capture_http(monkeypatch)
    hosts = [f"h{i}.example" for i in range(101)]
    origin_tls.set_hostname_associations("t", "z", "c1", hosts, enabled=True, existing={})
    puts = [c for c in calls if c[0] == "PUT"]
    assert [len(c[2]["config"]) for c in puts] == [100, 1]


def test_associations_empty_hostnames_raises() -> None:
    with pytest.raises(ValueError):
        origin_tls.set_hostname_associations("t", "z", "c1", [], enabled=True, existing={})
