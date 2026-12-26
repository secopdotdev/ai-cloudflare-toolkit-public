"""A check that cannot judge, or an answer that cannot be read, never counts as a pass.

`urlopen` is replaced in every test: nothing reaches Cloudflare.
"""
from __future__ import annotations

import io
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import pytest

from cloudflare_toolkit import origin_tls
from cloudflare_toolkit.cli import main
from cloudflare_toolkit.hsts import apply_hsts

_TOKEN = ["--token", "fake-token"]
_GOOD_STS = {
    "enabled": True, "max_age": 15552000, "include_subdomains": True,
    "nosniff": True, "preload": False,
}
_Route = Callable[[str, str], object]


class _Api:
    """Answers by path. *route* returns a result, a whole answer (with `success`) or raises."""

    def __init__(self, route: _Route) -> None:
        self.route = route
        self.writes: list[str] = []

    def __call__(self, request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        url = urllib.parse.urlsplit(request.full_url)
        method = request.get_method()
        if method != "GET":
            self.writes.append(method)
        answer = self.route(url.path.removeprefix("/client/v4"), url.query)
        if isinstance(answer, bytes):
            return io.BytesIO(answer)
        whole: object = {"success": True, "errors": [], "result": answer}
        if isinstance(answer, dict) and "success" in answer:
            whole = cast(dict[str, object], answer)
        return io.BytesIO(json.dumps(whole).encode())


def _http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("u", code, "no", None, io.BytesIO(b"{}"))  # type: ignore[arg-type]


def _install(monkeypatch: pytest.MonkeyPatch, route: _Route) -> _Api:
    api = _Api(route)

    def no_wait(_seconds: float) -> None:
        return None

    monkeypatch.setattr(urllib.request, "urlopen", api)
    monkeypatch.setattr("cloudflare_toolkit._http.time.sleep", no_wait)
    return api


def _zones(query: str) -> list[dict[str, str]]:
    name = urllib.parse.parse_qs(query)["name"][0]
    return [{"id": "z-" + name, "name": name}] if name.endswith(".com") else []


def _secure(path: str, query: str) -> object:
    if path == "/zones":
        return _zones(query)
    setting = path.rsplit("/", 1)[1]
    values: dict[str, object] = {
        "ssl": "strict", "min_tls_version": "1.2", "always_use_https": "on", "waf": "on",
        "security_header": {"strict_transport_security": _GOOD_STS},
    }
    return {"value": values[setting]}


def _raising(error: Exception, when: Callable[[str, str], bool]) -> _Route:
    def route(path: str, query: str) -> object:
        if when(path, query):
            raise error
        return _secure(path, query)

    return route


# ── posture report ───────────────────────────────────────────────────────────


def _answering(suffix: str, answer: object) -> _Route:
    def route(path: str, query: str) -> object:
        return answer if path.endswith(suffix) else _secure(path, query)

    return route


def _is_lookup(path: str, _query: str) -> bool:
    return path == "/zones"


def _is_setting(path: str, _query: str) -> bool:
    return path != "/zones"


def _any(_path: str, _query: str) -> bool:
    return True


def _is_waf(path: str, _query: str) -> bool:
    return path.endswith("/waf")


def _is_ssl(path: str, _query: str) -> bool:
    return path.endswith("/ssl")


@pytest.mark.parametrize(
    "route",
    [
        _raising(_http_error(500), _is_lookup),
        _raising(urllib.error.URLError("no network"), _any),
        _raising(_http_error(403), _is_setting),
        _raising(_http_error(500), _is_waf),
        _raising(TimeoutError("timed out"), _is_ssl),
        _answering("/zones", b"<html>"),
        _answering("security_header", {"value": {}}),
        _answering("security_header", None),
        _answering("security_header", {"value": None}),
    ],
    ids=[
        "lookup-500", "no-network", "403-on-settings", "one-setting-500", "read-timeout",
        "lookup-not-json", "hsts-missing", "null-result", "null-value",
    ],
)
def test_posture_exits_2_when_it_cannot_judge(
    route: _Route, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _install(monkeypatch, route)

    assert main(["posture", "report", "--fqdn", "example.com", *_TOKEN]) == 2
    assert "No Cloudflare zone found" not in capsys.readouterr().err


def test_posture_still_checks_the_zones_after_one_it_could_not_look_up(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _install(monkeypatch, _raising(_http_error(500), lambda _p, q: "broken.com" in q))

    code = main(["posture", "report", "--fqdn", "broken.com", "example.com", *_TOKEN])

    assert code == 2
    captured = capsys.readouterr()
    assert "Score: 5/5" in captured.out
    assert "broken.com" in captured.err


# ── certmanager preflight ────────────────────────────────────────────────────


def _certmanager(
    *, paused: bool = False, policies: Exception | None = None
) -> _Route:
    def route(path: str, query: str) -> object:
        if path == "/user/tokens/verify":
            return {"id": "t1", "status": "active"}
        if path == "/user/tokens/t1":
            if policies:
                raise policies
            return {"policies": [{"permission_groups": [{"name": "DNS Write"}]}]}
        if path == "/zones":
            return [{"id": "z1", "name": "example.com", "paused": paused}]
        return {"id": "r1"} if query == "" else []

    return route


@pytest.mark.parametrize(
    ("route", "extra", "code"),
    [
        (_certmanager(paused=True), [], 2),
        (_certmanager(paused=True), ["--write-probe"], 2),
        (_certmanager(policies=_http_error(403)), [], 2),
        (_certmanager(policies=_http_error(403)), ["--write-probe", "--dry-run"], 2),
        (_certmanager(policies=_http_error(403)), ["--write-probe"], 0),  # the probe proves it
        (_certmanager(), [], 0),
    ],
    ids=["paused", "paused-probed", "unread", "unread-dry-probe", "unread-probed", "ready"],
)
def test_certmanager_exit_code_passes_only_a_proven_token(
    route: _Route, extra: list[str], code: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install(monkeypatch, route)

    assert main(["certmanager", "preflight", "--fqdn", "example.com", *extra, *_TOKEN]) == code


# ── unreadable answers ───────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "result",
    [{}, None, {"value": None}, {"value": {}}, {"value": {"strict_transport_security": None}}],
)
def test_hsts_apply_does_not_write_over_an_answer_without_a_policy(
    result: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    def route(path: str, query: str) -> object:
        if path == "/zones":
            return _zones(query)
        return {"success": True, "result": result}

    api = _install(monkeypatch, route)

    with pytest.raises(RuntimeError, match="no strict_transport_security"):
        apply_hsts("fake-token", "example.com", {})
    assert api.writes == []


@pytest.mark.parametrize(
    "lister", [origin_tls.list_client_certs, origin_tls.list_hostname_certs]
)
def test_a_certificate_list_with_more_pages_is_refused(
    lister: Callable[[str, str], list[dict[str, Any]]], monkeypatch: pytest.MonkeyPatch
) -> None:
    info = {"total_pages": 2}
    _install(monkeypatch, lambda _p, _q: {"success": True, "result": [], "result_info": info})

    with pytest.raises(RuntimeError, match="2 pages"):
        lister("fake-token", "z1")


@pytest.mark.parametrize("result", [None, {}])
def test_tls_status_reports_an_unreadable_setting_as_an_error(
    result: object, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def route(path: str, query: str) -> object:
        if path == "/zones":
            return _zones(query)
        if path.endswith("/settings"):
            return {"success": True, "result": result}
        return []

    _install(monkeypatch, route)

    assert main(["tls", "status", "--fqdn", "example.com", *_TOKEN]) == 1
    captured = capsys.readouterr()
    assert captured.err.startswith("WARNING: --token") and "ERROR:" in captured.err
    assert captured.out == ""


def test_a_space_in_a_name_is_an_error_not_a_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def no_network(*_a: object, **_k: object) -> None:
        raise AssertionError("the request must be refused before connecting")

    monkeypatch.setattr(socket, "create_connection", no_network)

    assert main(["dns", "list", "--fqdn", "my domain.com", *_TOKEN]) == 1
    assert "ERROR:" in capsys.readouterr().err


# ── ip freshness ─────────────────────────────────────────────────────────────


def _ips(ipv4: list[str], ipv6: list[str]) -> _Route:
    return lambda _p, _q: {"ipv4_cidrs": ipv4, "ipv6_cidrs": ipv6, "etag": "same"}


def test_an_equal_etag_does_not_hide_different_ranges(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    snapshot = tmp_path / "snap.json"
    old = {"etag": "same", "ipv4_cidrs": ["192.0.2.0/24"], "ipv6_cidrs": ["2001:db8::/32"]}
    snapshot.write_text(json.dumps(old), encoding="utf-8")
    _install(monkeypatch, _ips(["198.51.100.0/24"], ["2001:db8::/32"]))

    assert main(["ip", "freshness", "--snapshot", str(snapshot)]) == 1


@pytest.mark.parametrize(
    ("ipv4", "ipv6"), [([], []), ([], ["2001:db8::/32"]), (["192.0.2.0/24"], [])]
)
def test_an_empty_range_list_is_neither_current_nor_saved(
    ipv4: list[str], ipv6: list[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    snapshot = tmp_path / "snap.json"
    _install(monkeypatch, _ips(ipv4, ipv6))

    assert main(["ip", "freshness", "--snapshot", str(snapshot), "--update"]) == 2
    assert not snapshot.exists()
