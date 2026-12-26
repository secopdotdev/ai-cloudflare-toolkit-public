"""End-to-end checks for `cft firewall digest`."""
from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from cloudflare_toolkit import cli


def _digest(argv: list[str]) -> int:
    return cli.main(["firewall", "digest", *argv])


def _make_cm(data: dict[str, Any]) -> MagicMock:
    """Return a context-manager mock whose .read() returns JSON bytes."""
    cm = MagicMock()
    cm.read.return_value = json.dumps(data).encode()
    cm.__enter__ = MagicMock(return_value=cm)
    cm.__exit__ = MagicMock(return_value=False)
    return cm


_ZONE_RESP: dict[str, Any] = {"result": [{"id": "abc123zone"}]}

_EVENTS: list[dict[str, Any]] = [
    {
        "action": "block",
        "clientCountryName": "CN",
        "clientIP": "1.2.3.4",
        "clientRequestHTTPHost": "example.com",
        "clientRequestHTTPMethodName": "GET",
        "clientRequestPath": "/wp-admin/",
        "datetime": "2024-01-01T00:00:00Z",
        "rayName": "ray1",
        "ruleId": "managed:abc123",
        "source": "firewall_managed",
        "userAgent": "python-requests/2.28",
    },
    {
        "action": "block",
        "clientCountryName": "RU",
        "clientIP": "1.2.3.4",
        "clientRequestHTTPHost": "example.com",
        "clientRequestHTTPMethodName": "POST",
        "clientRequestPath": "/.env",
        "datetime": "2024-01-01T00:00:01Z",
        "rayName": "ray2",
        "ruleId": "managed:abc123",
        "source": "firewall_managed",
        "userAgent": "curl/7.81",
    },
    {
        "action": "challenge",
        "clientCountryName": "RU",
        "clientIP": "5.6.7.8",
        "clientRequestHTTPHost": "example.com",
        "clientRequestHTTPMethodName": "GET",
        "clientRequestPath": "/wp-login.php",
        "datetime": "2024-01-01T00:00:02Z",
        "rayName": "ray3",
        "ruleId": "custom:xyz789",
        "source": "firewall_custom",
        "userAgent": "Mozilla/5.0",
    },
]

_GQL_RESP: dict[str, Any] = {
    "data": {
        "viewer": {
            "zones": [{"firewallEventsAdaptive": _EVENTS}]
        }
    }
}

_EMPTY_GQL_RESP: dict[str, Any] = {
    "data": {
        "viewer": {
            "zones": [{"firewallEventsAdaptive": []}]
        }
    }
}

_ERROR_GQL_RESP: dict[str, Any] = {
    "errors": [{"message": "Unauthorized"}],
    "data": None,
}


def _two_call_side_effect(gql_data: dict[str, Any]) -> list[MagicMock]:
    """side_effect list for zone-GET then GraphQL-POST."""
    return [_make_cm(_ZONE_RESP), _make_cm(gql_data)]


class TestHappyPath:
    def test_top_ip_in_digest(self, capsys: pytest.CaptureFixture[str]) -> None:
        with patch("urllib.request.urlopen", side_effect=_two_call_side_effect(_GQL_RESP)):
            rc = _digest(["--fqdn", "example.com", "--token", "tok-test", "--top", "10"])
        assert rc == 0
        out = capsys.readouterr().out
        # 1.2.3.4 appears in 2 events — must be in output
        assert "1.2.3.4" in out
        # heading present
        assert "Cloudflare Threat Digest" in out
        assert "example.com" in out


class TestZeroEvents:
    def test_exits_0_with_no_events_message(self, capsys: pytest.CaptureFixture[str]) -> None:
        with patch(
            "urllib.request.urlopen",
            side_effect=_two_call_side_effect(_EMPTY_GQL_RESP),
        ):
            rc = _digest(["--fqdn", "example.com", "--token", "tok-test"])
        assert rc == 0
        err = capsys.readouterr().err
        assert "No events" in err


class TestGraphQLError:
    def test_exits_1_on_graphql_error(self, capsys: pytest.CaptureFixture[str]) -> None:
        with patch(
            "urllib.request.urlopen",
            side_effect=_two_call_side_effect(_ERROR_GQL_RESP),
        ):
            rc = _digest(["--fqdn", "example.com", "--token", "tok-test"])
        assert rc == 1
        err = capsys.readouterr().err
        assert "ERROR" in err


class TestJsonFlag:
    def test_each_line_valid_json_with_client_ip(self, capsys: pytest.CaptureFixture[str]) -> None:
        with patch("urllib.request.urlopen", side_effect=_two_call_side_effect(_GQL_RESP)):
            rc = _digest(["--fqdn", "example.com", "--token", "tok-test", "--json"])
        assert rc == 0
        out = capsys.readouterr().out
        lines = [ln for ln in out.splitlines() if ln.strip()]
        assert len(lines) == len(_EVENTS)
        for line in lines:
            obj = json.loads(line)
            assert "clientIP" in obj


class TestHoursClamping:
    def test_hours_30_clamped_to_23(self, capsys: pytest.CaptureFixture[str]) -> None:
        with patch("urllib.request.urlopen", side_effect=_two_call_side_effect(_GQL_RESP)):
            rc = _digest(["--fqdn", "example.com", "--token", "tok-test", "--hours", "30"])
        assert rc == 0
        err = capsys.readouterr().err
        assert "23" in err
        assert "clamped" in err.lower()


class TestTokenFromArg:
    def test_token_from_explicit_arg(self, capsys: pytest.CaptureFixture[str]) -> None:
        with patch("urllib.request.urlopen", side_effect=_two_call_side_effect(_GQL_RESP)):
            rc = _digest(["--fqdn", "example.com", "--token", "tok-test"])  # noqa: S106
        assert rc == 0
        out = capsys.readouterr().out
        assert "Cloudflare Threat Digest" in out
