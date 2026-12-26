# ruff: noqa: ANN001, ANN201, ANN202
# pyright: basic
"""Zone lookup walks labels, so `example.co.uk` is not looked up as `co.uk`."""
from __future__ import annotations

import json
from unittest.mock import patch

import pytest

from cloudflare_toolkit import _http
from cloudflare_toolkit.cli import certmanager, main
from cloudflare_toolkit.dns import CloudflareClient


def _fake_get(queried):
    """Only the zone `example.co.uk` exists; record every name asked for."""

    def get(token, path):
        name = path.split("name=")[1].split("&")[0]
        queried.append(name)
        zones = [{"id": "zoneUK", "paused": False}] if name == "example.co.uk" else []
        return {"success": True, "result": zones}

    return get


@pytest.mark.parametrize(
    ("fqdn", "asked"),
    [
        ("example.co.uk", ["example.co.uk"]),
        ("app.example.co.uk.", ["app.example.co.uk", "example.co.uk"]),
    ],
)
def test_resolve_zone_id_walks_labels(fqdn, asked):
    queried: list[str] = []
    with patch.object(_http, "api_get", _fake_get(queried)):
        assert _http.resolve_zone_id("t", fqdn) == "zoneUK"
    assert queried == asked


def test_resolve_zone_id_unknown_name_never_asks_for_the_tld():
    queried: list[str] = []
    fake = _fake_get(queried)
    with patch.object(_http, "api_get", fake), pytest.raises(ValueError, match="nope"):
        _http.resolve_zone_id("t", "app.nope.org")
    assert queried == ["app.nope.org", "nope.org"]


def test_certmanager_zone_check_walks_labels():
    queried: list[str] = []
    with patch.object(certmanager, "api_get", _fake_get(queried)):
        result, zone_id, _paused = certmanager.check_zone_exists("t", "app.example.co.uk")
    assert (result.status, zone_id) == ("PASS", "zoneUK")


def _child_lookup_fails(queried):
    """The child name's lookup answers `success: false`; its parent is a zone."""

    def answer(name):
        queried.append(name)
        if name == "app.example.com":
            return {"success": False, "errors": [{"message": "boom"}], "result": None}
        return {"success": True, "result": [{"id": "parent", "paused": False}]}

    return answer


def test_find_zone_id_failed_child_lookup_never_reaches_the_parent():
    queried: list[str] = []
    answer = _child_lookup_fails(queried)
    client = CloudflareClient("t")

    def request(_method, path):
        return answer(path.split("name=")[1].split("&")[0])

    with patch.object(client, "_request", request), pytest.raises(RuntimeError, match="boom"):
        client.find_zone_id("app.example.com")
    assert queried == ["app.example.com"]


def test_certmanager_failed_child_lookup_never_reaches_the_parent():
    queried: list[str] = []
    answer = _child_lookup_fails(queried)

    def get(_token, path):
        return answer(path.split("name=")[1].split("&")[0])

    with patch.object(certmanager, "api_get", get):
        result, zone_id, _paused = certmanager.check_zone_exists("t", "app.example.com")
    assert (result.status, zone_id) == ("FAIL", None)
    assert "boom" in result.detail
    assert queried == ["app.example.com"]


def test_certmanager_preflight_zone_check_walks_labels(capsys):
    queried: list[str] = []
    zones = _fake_get(queried)

    def get(token, path):
        if path.startswith("/zones?"):
            return zones(token, path)
        return {"success": True, "result": {"status": "active"} if "verify" in path else []}

    with patch.object(certmanager, "api_get", get):
        main(["certmanager", "preflight", "--fqdn", "app.example.co.uk", "--token", "t", "--json"])
    check = json.loads(capsys.readouterr().out)["checks"][1]
    assert (check["status"], check["detail"]) == ("PASS", "zone_id=zoneUK")


# A server that ignored the `name` filter lists other zones; none of them may be used.
_UNRELATED = {"success": True, "result": [{"id": "OTHER", "name": "unrelated.test"}]}
_SECOND = {
    "success": True,
    "result": [{"id": "OTHER", "name": "unrelated.test"}, {"id": "mine", "name": "Example.com"}],
}


@pytest.mark.parametrize("method", ["find_zone_id", "get_zone_id"])
def test_dns_client_uses_only_the_zone_it_asked_for(method):
    client = CloudflareClient("t")
    with patch.object(client, "_request", return_value=_UNRELATED), pytest.raises(RuntimeError):
        getattr(client, method)("example.com")
    with patch.object(client, "_request", return_value=_SECOND):
        assert getattr(client, method)("example.com") == "mine"


def test_resolve_zone_id_uses_only_the_zone_it_asked_for():
    with patch.object(_http, "api_get", return_value=_UNRELATED), pytest.raises(ValueError):
        _http.resolve_zone_id("t", "example.com")
    with patch.object(_http, "api_get", return_value=_SECOND):
        assert _http.resolve_zone_id("t", "example.com") == "mine"


def test_a_punycode_name_matches_the_unicode_zone_name():
    zones = {"success": True, "result": [{"id": "idn", "name": "bücher.example"}]}
    with patch.object(_http, "api_get", return_value=zones):
        assert _http.resolve_zone_id("t", "xn--bcher-kva.example") == "idn"


def test_certmanager_zone_check_uses_only_the_zone_it_asked_for():
    with patch.object(certmanager, "api_get", return_value=_UNRELATED):
        result, zone_id, _paused = certmanager.check_zone_exists("t", "example.com")
    assert (result.status, zone_id) == ("FAIL", None)


# IDNA 2008 labels that Python's IDNA 2003 codec rewrites or rejects.
_IDN = [
    ("xn--fa-hia.example", "fa\u00df.example"),  # sharp s
    ("xn--nxasmm1c.example", "\u03b2\u03cc\u03bb\u03bf\u03c2.example"),  # final sigma
    ("XN--FA-HIA.Example.", "Fa\u00df.example"),
]


@pytest.mark.parametrize(("asked", "listed"), _IDN)
def test_an_idn_zone_matches_its_punycode_name(asked, listed):
    zones = {"success": True, "result": [{"id": "idn", "name": listed}]}
    with patch.object(_http, "api_get", return_value=zones):
        assert _http.resolve_zone_id("t", asked) == "idn"


def test_a_right_to_left_label_ending_in_a_digit_matches():
    name = "\u05d0\u05d1-1"
    zones = [{"id": "idn", "name": f"{name}.example"}]
    asked = "xn--" + name.encode("punycode").decode() + ".example"
    assert _http.zones_named(zones, asked) == zones


def test_an_idn_child_zone_is_not_answered_by_its_parent():
    child = "xn--fa-hia.example.com"
    listed = {child: "fa\u00df.example.com", "example.com": "example.com"}
    client = CloudflareClient("t")

    def request(_method, path):
        name = path.split("name=")[1].split("&")[0]
        zone = {"id": "CHILD" if name == child else "PARENT", "name": listed.get(name)}
        return {"success": True, "result": [zone] if name in listed else []}

    with patch.object(client, "_request", side_effect=request):
        assert client.find_zone_id(f"app.{child}") == "CHILD"


def test_sharp_s_and_double_s_are_different_zones():
    assert _http.zones_named([{"name": "fass.example"}], "xn--fa-hia.example") == []
