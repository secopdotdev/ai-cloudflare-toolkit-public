"""`cft token audit` never says OK for a token that cannot do the work."""
from __future__ import annotations

import io
import json
import urllib.error
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from cloudflare_toolkit import broker
from cloudflare_toolkit.cli import main
from cloudflare_toolkit.cli import token as cli_token

ALL = sorted({n for names in cli_token.REQUIRED_SCOPES.values() for n in names})


def _resp(result: dict[str, Any]) -> MagicMock:
    m = MagicMock()
    m.__enter__.return_value = m
    m.read.return_value = json.dumps({"success": True, "result": result}).encode()
    return m


def _err(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("u", code, "x", {}, io.BytesIO(b"{}"))  # type: ignore[arg-type]


def _policy(effect: str, names: list[str]) -> dict[str, Any]:
    return {"effect": effect, "permission_groups": [{"name": n} for n in names]}


def _audit(status: str, policies: list[dict[str, Any]], *extra: str) -> int:
    replies = [_resp({"id": "t1", "status": status}), _resp({"policies": policies})]
    with patch("urllib.request.urlopen", side_effect=replies):
        return main(["token", "audit", "--token", "fake-token", *extra])


@pytest.mark.parametrize("status", ["disabled", "expired"])
@pytest.mark.parametrize("extra", [(), ("--json",)])
def test_a_token_that_is_not_active_fails(
    status: str, extra: tuple[str, ...], capsys: pytest.CaptureFixture[str]
) -> None:
    assert _audit(status, [_policy("allow", ALL)], *extra) == 1
    out, err = capsys.readouterr()
    assert "OK" not in out
    assert '"ok": true' not in out
    assert f"status={status}" in err


def test_a_deny_policy_grants_nothing(capsys: pytest.CaptureFixture[str]) -> None:
    assert _audit("active", [_policy("deny", ALL)]) == 1
    assert "✓" not in capsys.readouterr().out


def test_a_deny_policy_takes_away_what_another_allows(
    capsys: pytest.CaptureFixture[str],
) -> None:
    policies = [_policy("allow", ALL), _policy("deny", ["DNS Write"])]
    assert _audit("active", policies, "--json") == 1
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert {r["use_case"]: r["missing"] for r in rows if not r["ok"]} == {"dns": ["DNS Write"]}


@pytest.mark.parametrize(
    ("extra", "permission"),
    [((), "API Tokens Read"), (("--account-id", "a1"), "Account API Tokens Read")],
)
def test_a_403_on_the_detail_read_names_the_missing_permission(
    extra: tuple[str, ...], permission: str, capsys: pytest.CaptureFixture[str]
) -> None:
    replies = [_resp({"id": "t1", "status": "active"}), _err(403)]
    with patch("urllib.request.urlopen", side_effect=replies):
        assert main(["token", "audit", "--token", "fake-token", *extra]) == 2
    err = capsys.readouterr().err
    assert permission in err
    assert "verification failed" not in err


def test_the_audit_takes_the_account_id_it_asks_for() -> None:
    replies = [
        _resp({"id": "t1", "status": "active"}),
        _resp({"policies": [_policy("allow", [*ALL, "Account API Tokens Read"])]}),
    ]
    with patch("urllib.request.urlopen", side_effect=replies) as urlopen:
        assert main(["token", "audit", "--account-id", "a1", "--token", "fake-token"]) == 0
    assert "/accounts/a1/tokens/verify" in urlopen.call_args_list[0].args[0].full_url


def test_broker_verifies_an_account_owned_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    with patch("urllib.request.urlopen", return_value=_resp({"status": "active"})) as urlopen:
        assert broker.main(["--verify", "--account-id", "a1", "--token", "fake-token",
                            "--zone-id", "z", "--store", "env", "--env-path", ".env"]) == 0
    assert urlopen.call_args.args[0].full_url.endswith("/accounts/a1/tokens/verify")


@pytest.mark.parametrize("verb", ["verify", "audit"])
def test_only_a_cfat_token_is_told_to_pass_the_account_id(
    verb: str, capsys: pytest.CaptureFixture[str]
) -> None:
    with patch("urllib.request.urlopen", side_effect=_err(401)):
        main(["token", verb, "--token", "fake-token"])
    assert "--account-id" not in capsys.readouterr().err


def test_an_unknown_effect_is_not_an_allow(capsys: pytest.CaptureFixture[str]) -> None:
    assert _audit("active", [_policy("something-new", ALL)]) == 1
    assert "✓" not in capsys.readouterr().out


def test_another_error_on_the_detail_read_keeps_its_code(
    capsys: pytest.CaptureFixture[str],
) -> None:
    replies = [_resp({"id": "t1", "status": "active"}), _err(404)]
    with patch("urllib.request.urlopen", side_effect=replies):
        assert main(["token", "audit", "--token", "fake-token"]) == 2
    assert "HTTP 404" in capsys.readouterr().err


def test_the_broker_refuses_an_id_that_changes_the_path(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with patch("urllib.request.urlopen") as urlopen, pytest.raises(SystemExit) as refused:
        broker.main(["--verify", "--account-id", "a/../b", "--token", "fake-token"])
    assert refused.value.code == 2
    urlopen.assert_not_called()
    assert "--account-id" in capsys.readouterr().err


# ── fail-closed reading of policies ───────────────────────────────────────────────

_FUTURE = "2999-01-01T00:00:00Z"
_UNREADABLE = ["soon", "", 5, "2000-01-01T00:00:00"]  # the last one has no time zone


def _with_ids(effect: str, names: list[str]) -> dict[str, Any]:
    groups = [{"id": f"id-{n}", "name": n} for n in names]
    return {"effect": effect, "permission_groups": groups}


def _unnamed(effect: str, *groups: dict[str, Any]) -> dict[str, Any]:
    return {"effect": effect, "permission_groups": list(groups)}


def _rows(capsys: pytest.CaptureFixture[str]) -> dict[str, dict[str, Any]]:
    lines = capsys.readouterr().out.splitlines()
    return {row["use_case"]: row for row in map(json.loads, lines)}


def _missing(rows: dict[str, dict[str, Any]]) -> dict[str, list[str]]:
    return {name: row["missing"] for name, row in rows.items() if not row["ok"]}


def test_a_deny_group_without_a_name_is_resolved_by_id(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # The deny comes first: resolution must not depend on the order of the policies.
    policies = [_unnamed("deny", {"id": "id-DNS Write"}), _with_ids("allow", ALL)]
    assert _audit("active", policies, "--json") == 1
    rows = _rows(capsys)
    assert _missing(rows) == {"dns": ["DNS Write"]}
    assert rows["dns"]["denied"] == ["DNS Write"]


@pytest.mark.parametrize("group", [{"id": "id-other"}, {}, {"id": "id-other", "name": ""}])
@pytest.mark.parametrize("extra", [(), ("--json",)])
def test_a_deny_group_that_cannot_be_resolved_fails_every_use_case(
    group: dict[str, Any], extra: tuple[str, ...], capsys: pytest.CaptureFixture[str]
) -> None:
    assert _audit("active", [_with_ids("allow", ALL), _unnamed("deny", group)], *extra) == 1
    out, err = capsys.readouterr()
    assert "cannot tell" in err
    assert "deny" in err
    assert "✓" not in out
    if extra:
        rows = [json.loads(line) for line in out.splitlines()]
        assert [r["ok"] for r in rows] == [False] * len(cli_token.REQUIRED_SCOPES)


@pytest.mark.parametrize(
    ("allowed", "denied", "use_case"),
    [
        ("DNS Write", "DNS Read", "dns"),
        ("DNS:Edit", "DNS Read", "dns"),
        ("DNS:Edit", "DNS Write", "dns"),
        ("Zone Settings Write", "Zone Settings Read", "hsts"),
        ("SSL and Certificates Write", "SSL and Certificates Read", "aop"),
    ],
)
def test_a_denied_read_also_removes_the_write(
    allowed: str, denied: str, use_case: str, capsys: pytest.CaptureFixture[str]
) -> None:
    # `DNS:Edit` stands in for `DNS Write`, so only it can satisfy the dns row.
    names = sorted({*(n for n in ALL if n != "DNS Write" or allowed != "DNS:Edit"), allowed})
    policies = [_policy("allow", names), _policy("deny", [denied])]
    assert _audit("active", policies, "--json") == 1
    assert list(_missing(_rows(capsys))) == [use_case]


def test_a_denied_write_leaves_the_read(capsys: pytest.CaptureFixture[str]) -> None:
    policies = [_policy("allow", [*ALL, "Zone Write"]), _policy("deny", ["Zone Write"])]
    assert _audit("active", policies, "--json") == 0
    assert all(row["denied"] == [] for row in _rows(capsys).values())


def test_the_table_names_what_a_deny_removed(capsys: pytest.CaptureFixture[str]) -> None:
    policies = [_policy("allow", ALL), _policy("deny", ["DNS Write", "Never Held Read"])]
    assert _audit("active", policies) == 1
    lines = capsys.readouterr().out.splitlines()
    assert [ln for ln in lines if ln.startswith("Denied")] == ["Denied by policy: DNS Write"]


def test_nothing_denied_prints_no_denied_line(capsys: pytest.CaptureFixture[str]) -> None:
    assert _audit("active", [_policy("allow", ALL)]) == 0
    assert "Denied" not in capsys.readouterr().out


def test_the_held_line_names_the_permission_that_is_held(
    capsys: pytest.CaptureFixture[str],
) -> None:
    names = [n for n in ALL if n != "DNS Write"]
    assert _audit("active", [_policy("allow", [*names, "DNS:Edit"])]) == 0
    lines = capsys.readouterr().out.splitlines()
    [held] = [ln for ln in lines if ln.startswith("Held permissions:")]
    assert "DNS:Edit" in held


def _verified(not_before: object) -> MagicMock:
    return _resp({"id": "t1", "status": "active", "not_before": not_before})


@pytest.mark.parametrize("not_before", [_FUTURE, *_UNREADABLE])
def test_a_token_that_cannot_be_used_yet_fails_the_audit(
    not_before: object, capsys: pytest.CaptureFixture[str]
) -> None:
    replies = [_verified(not_before), _resp({"policies": [_policy("allow", ALL)]})]
    with patch("urllib.request.urlopen", side_effect=replies):
        assert main(["token", "audit", "--token", "fake-token"]) == 1
    out, err = capsys.readouterr()
    assert "OK" not in out
    assert "not_before" in err


@pytest.mark.parametrize("not_before", [None, "2000-01-01T00:00:00Z", "2000-01-01T00:00:00+02:00"])
def test_a_not_before_in_the_past_is_fine(not_before: object) -> None:
    replies = [_verified(not_before), _resp({"policies": [_policy("allow", ALL)]})]
    with patch("urllib.request.urlopen", side_effect=replies):
        assert main(["token", "audit", "--token", "fake-token"]) == 0


def _preflight(
    policies: list[dict[str, Any]], capsys: pytest.CaptureFixture[str]
) -> tuple[int, dict[str, Any]]:
    replies = [
        _verified(None),
        _zones(),
        _resp({"policies": policies}),
        _resp([]),  # type: ignore[arg-type]
    ]
    with patch("urllib.request.urlopen", side_effect=replies):
        code = main(["certmanager", "preflight", "--fqdn", "example.com",
                     "--token", "fake-token", "--json"])
    checks = json.loads(capsys.readouterr().out)["checks"]
    return code, next(c for c in checks if c["name"] == "Token has DNS Write")


def _zones() -> MagicMock:
    return _resp([{"id": "z1", "name": "example.com", "paused": False}])  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("policies", "removed"),
    [
        ([_policy("allow", ["DNS Write"]), _policy("deny", ["DNS Write"])], ["DNS Write"]),
        ([_policy("allow", ["DNS Write"]), _policy("deny", ["DNS Read"])], ["DNS Write"]),
        ([_with_ids("allow", ["DNS Write"]), _unnamed("deny", {"id": "id-DNS Write"})],
         ["DNS Write"]),
        ([_policy("deny", ["DNS Write"])], []),
        ([_policy("something-new", ["DNS Write"])], []),
    ],
)
def test_preflight_fails_a_denied_dns_write(
    policies: list[dict[str, Any]], removed: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    code, check = _preflight(policies, capsys)
    assert (code, check["status"], check["denied"]) == (1, "FAIL", removed)
    for name in removed:
        assert name in check["detail"]


def test_preflight_fails_when_it_cannot_tell(capsys: pytest.CaptureFixture[str]) -> None:
    policies = [_policy("allow", ["DNS Write"]), _unnamed("deny", {"id": "id-other"})]
    code, check = _preflight(policies, capsys)
    assert (code, check["status"]) == (1, "FAIL")
    assert "cannot tell" in check["detail"]


@pytest.mark.parametrize("name", ["DNS Write", "DNS:Edit"])
def test_preflight_passes_either_name_of_dns_write(
    name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    code, check = _preflight([_policy("allow", [name])], capsys)
    assert (code, check["status"], check["denied"]) == (0, "PASS", [])


@pytest.mark.parametrize("not_before", [_FUTURE, *_UNREADABLE])
def test_preflight_fails_check_1_for_a_token_that_cannot_be_used_yet(
    not_before: object, capsys: pytest.CaptureFixture[str]
) -> None:
    with patch("urllib.request.urlopen", side_effect=[_verified(not_before)]):
        assert main(["certmanager", "preflight", "--fqdn", "example.com",
                     "--token", "fake-token", "--json"]) == 1
    checks = json.loads(capsys.readouterr().out)["checks"]
    assert [(c["name"], c["status"]) for c in checks] == [("Token valid", "FAIL")]
    assert "not_before" in checks[0]["detail"]


@pytest.mark.parametrize(
    ("extra", "permission"),
    [((), "API Tokens Read"), (("--account-id", "a1"), "Account API Tokens Read")],
)
def test_preflight_names_the_missing_token_read_permission(
    extra: tuple[str, ...], permission: str, capsys: pytest.CaptureFixture[str]
) -> None:
    replies = [_verified(None), _zones(), _err(403), _resp([])]  # type: ignore[arg-type]
    with patch("urllib.request.urlopen", side_effect=replies):
        main(["certmanager", "preflight", "--fqdn", "example.com",
              "--token", "fake-token", *extra])
    out = capsys.readouterr().out
    assert f"lacks {permission}" in out
    assert "User Tokens Read" not in out


def test_the_preflight_reads_a_deny_the_same_way() -> None:
    policies = [_policy("allow", ["DNS Write"]), _policy("deny", ["DNS Write"])]
    replies = [_verified(None), _zones(), _resp({"policies": policies}), _resp([])]  # type: ignore[arg-type]
    with patch("urllib.request.urlopen", side_effect=replies):
        argv = ["certmanager", "preflight", "--fqdn", "example.com", "--token", "fake-token"]
        assert main(argv) == 1
