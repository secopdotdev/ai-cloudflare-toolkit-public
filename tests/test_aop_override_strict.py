"""Strict CLOUDFLARE_AOP_ALLOW_FOREIGN_CERTS reader: the case table
(tests/aop_override_cases.json) run through both the pure parser and the file/process-env entry
point."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from cloudflare_toolkit import origin_tls

KEY = origin_tls.ALLOW_FOREIGN_ENV_KEY
_CASES = json.loads((Path(__file__).parent / "aop_override_cases.json").read_text("utf-8"))["cases"]
_IDS = [c["name"] for c in _CASES]


def _file(case: dict[str, Any]) -> str | None:
    return None if case["file"] is None else case["file"].replace("@K@", KEY)


@pytest.mark.parametrize("case", _CASES, ids=_IDS)
def test_pure_parser_matches_table(case: dict[str, Any]) -> None:
    enabled, notes = origin_tls.parse_foreign_override(_file(case), case["proc"])
    assert enabled is case["enabled"]
    if case["note"] is None:
        assert notes == []
    else:
        assert any(case["note"] in n for n in notes), notes
    if not enabled and notes:
        assert all("override NOT enabled" in n for n in notes)


@pytest.mark.parametrize("case", _CASES, ids=_IDS)
def test_file_and_process_env_entry_point_matches_table(
    case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if case["proc"] is None:
        monkeypatch.delenv(KEY, raising=False)
    else:
        monkeypatch.setenv(KEY, case["proc"])
    path = tmp_path / ".env"
    text = _file(case)
    if text is not None:
        path.write_bytes(text.encode("utf-8"))  # bytes: CRLF and BOM survive
    enabled, notes = origin_tls.foreign_override_decision(path)
    assert enabled is case["enabled"]
    assert (case["note"] is None) == (notes == [])
    assert origin_tls.foreign_override_enabled(path) is case["enabled"]


def test_none_path_uses_only_process_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(KEY, "true")
    assert origin_tls.foreign_override_decision(None) == (True, [])
    monkeypatch.delenv(KEY)
    assert origin_tls.foreign_override_decision(None) == (False, [])


def test_undecodable_file_is_not_enabled_not_a_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(KEY, raising=False)
    path = tmp_path / ".env"
    path.write_bytes(b"\xff\xfe" + f"{KEY}=true\n".encode())
    enabled, _ = origin_tls.foreign_override_decision(path)
    assert enabled is False


def test_duplicate_note_is_emitted_in_plan_and_refusal_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The note reaches stderr on --plan and on --apply refusal (never silent)."""
    monkeypatch.delenv(KEY, raising=False)
    env = tmp_path / ".env"
    env.write_bytes(f"{KEY}=true\n{KEY}=true\n".encode())
    cert = tmp_path / "c.pem"
    cert.write_text("NEW-PEM")
    plan: dict[str, Any] = {
        "zone_id": "z1", "foreign": ["f1"], "apply_blocked": "blocked", "conflicts": [],
    }
    note = f"{KEY} appears more than once; override NOT enabled"
    for apply in (False, True):
        with patch.object(origin_tls, "build_plan", return_value=plan) as bp:
            origin_tls.run_plan_apply(
                "tok", fqdn="example.com", cert_file=str(cert), key_file=str(cert),
                raw_hostnames=["h.example.com"], expected_zone="example.com",
                apply=apply, plan_sha256=None, env_path=str(env),
            )
        assert bp.call_args.kwargs["allow_foreign"] is False
        assert note in capsys.readouterr().err
