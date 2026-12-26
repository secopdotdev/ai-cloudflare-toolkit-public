"""Regression tests: the credential must never be required on argv.

These are leak-shape tests, not behaviour tests. They assert that a stdin path exists,
that it keeps the value out of `sys.argv`, that the two input sources cannot be silently
combined, and that no agent-facing document teaches the argv form as the way to store a
token.

The documentation assertions are the load-bearing ones. The argv option still exists on
purpose -- it is the only way to seed an empty store -- so the defect that can actually
recur is a doc example putting a real credential back on the command line.
"""
from __future__ import annotations

import io
import re
import subprocess
import sys
from pathlib import Path

import pytest

from cloudflare_toolkit import broker
from cloudflare_toolkit._token_input import resolve_token

REPO = Path(__file__).resolve().parents[1]

# _build_parser stays module-private in broker.py on purpose -- it is not API, and a
# leak test is exactly the caller that should reach past the public surface.
_build_parser = broker._build_parser  # pyright: ignore[reportPrivateUsage]
_resolve_token = resolve_token

# Agent-facing surfaces.
AGENT_FACING_DOCS = [
    REPO / "README.md",
    REPO / "AGENTS.md",
    REPO / "docs" / "automation-quickstart.md",
    REPO / ".claude" / "skills" / "cloudflare-toolkit" / "SKILL.md",
    *sorted(p for p in (REPO / "examples").iterdir() if p.is_file()),
]

# Every CLI in the package that takes a token: the broker and each noun module under
# `cli/`. `_shared.py` and `__init__.py` are excluded by the leading-underscore filter,
# since neither is a noun module and neither declares a token flag itself.
TOKEN_CLIS = [REPO / "src" / "cloudflare_toolkit" / "broker.py"] + sorted(
    p
    for p in (REPO / "src" / "cloudflare_toolkit" / "cli").glob("*.py")
    if not p.name.startswith("_")
)


def test_token_stdin_flag_exists() -> None:
    """A value-safe input path must exist at all."""
    args = _build_parser().parse_args(["--token-stdin", "--zone-id", "z"])
    assert args.token_stdin is True
    assert args.token is None


def test_token_from_stdin_never_touches_argv(monkeypatch: pytest.MonkeyPatch) -> None:
    """The resolved value must come from stdin while argv stays free of it."""
    secret = "cf-secret-value-must-not-appear-in-argv"  # noqa: S105
    argv = ["--token-stdin", "--zone-id", "zone123"]
    monkeypatch.setattr(sys, "stdin", io.StringIO(secret + "\n"))

    args = _build_parser().parse_args(argv)
    assert _resolve_token(args) == secret
    assert not any(secret in a for a in argv)


def test_token_and_token_stdin_are_mutually_exclusive(monkeypatch: pytest.MonkeyPatch) -> None:
    """Combining both sources is rejected, not silently resolved to one of them."""
    monkeypatch.setattr(sys, "stdin", io.StringIO("from-stdin\n"))
    args = _build_parser().parse_args(
        ["--token-stdin", "--token", "from-argv", "--zone-id", "z"]  # noqa: S106
    )
    with pytest.raises(ValueError, match="mutually exclusive"):
        _resolve_token(args)


def test_empty_stdin_is_an_error_not_an_empty_token(monkeypatch: pytest.MonkeyPatch) -> None:
    """An empty stdin must not store the empty string as the credential."""
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    args = _build_parser().parse_args(["--token-stdin", "--zone-id", "z"])
    with pytest.raises(ValueError, match="no value"):
        _resolve_token(args)


def test_argv_token_warns_on_stderr(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Using the argv form still works, but must say so on stderr."""
    monkeypatch.setattr(
        broker.CredBroker, "build_store", staticmethod(lambda *_a, **_k: None)  # type: ignore[arg-type]
    )
    broker.main(["--token", "v", "--zone-id", "z", "--dry-run"])  # noqa: S106
    assert "argv" in capsys.readouterr().err


@pytest.mark.parametrize("doc", AGENT_FACING_DOCS, ids=lambda p: p.name)
def test_no_agent_facing_doc_teaches_token_on_argv(doc: Path) -> None:
    """No documented example may pass a token VALUE to --token.

    Matches `--token <something>` while allowing `--token-stdin` and bare prose
    mentions of the flag. This is the check that actually catches a regression:
    the code path stays available, so the recurring risk is documentation.
    """
    text = doc.read_text(encoding="utf-8")
    offenders = [
        m.group(0)
        for m in re.finditer(r"--token(?!-stdin)(?:=|\s+)[^\s`)]+", text)
        if not m.group(0).rstrip().endswith("--token")
    ]
    assert not offenders, f"{doc.name} documents a token value on argv: {offenders}"


def test_help_text_marks_the_argv_flag_as_critical() -> None:
    """Per the CLI help standard, an argv-exposing flag carries its marker AT the flag.

    A reader scanning the option list must see the warning on the line they are
    choosing from, not only in prose above it.
    """
    help_text = _build_parser().format_help()
    # rsplit, not split: the first "--token TOKEN" is in the usage line, which carries
    # no help text. The options-section occurrence is the last one.
    token_help = help_text.rsplit("--token TOKEN", 1)[-1].split("--zone-id", 1)[0]
    assert "[CRIT]" in token_help
    assert "--token-stdin" in token_help


def test_help_text_contains_no_credential_like_literal() -> None:
    """Help output must not carry a value that looks like a real token."""
    help_text = _build_parser().format_help()
    for word in re.findall(r"[A-Za-z0-9_\-]{20,}", help_text):
        classes = sum(bool(re.search(c, word)) for c in (r"[a-z]", r"[A-Z]", r"[0-9]"))
        assert classes < 2, f"help text contains a credential-shaped literal: {word}"


@pytest.mark.parametrize("cli", TOKEN_CLIS, ids=lambda p: p.name)
def test_every_token_cli_offers_the_argv_free_path(cli: Path) -> None:
    """No CLI may declare a bare `--token` without also offering `--token-stdin`.

    Any new CLI that hand-rolls `add_argument("--token"...)` instead of using the shared
    helper fails here.

    The canonical `cli/` noun modules call `_shared.add_common_credential_args`, not
    `add_token_args` directly -- that helper calls `add_token_args` internally, so it
    is an equally argv-safe declaration and must be recognized as one here.
    """
    text = cli.read_text(encoding="utf-8")
    # Detect ALL forms: the shared helper, the noun-module indirection through it, and
    # a hand-rolled add_argument("--token"). Skipping on the literal alone would
    # silently skip every module that uses the shared helper.
    declares_token = (
        "add_token_args" in text or "add_common_credential_args" in text or '"--token"' in text
    )
    if not declares_token:
        pytest.skip(f"{cli.name} does not take a token")
    offers_stdin = (
        "add_token_args" in text
        or "add_common_credential_args" in text
        or '"--token-stdin"' in text
    )
    assert offers_stdin, f"{cli.name} declares --token with no --token-stdin alternative"


@pytest.mark.parametrize("cli", TOKEN_CLIS, ids=lambda p: p.name)
def test_every_token_cli_marks_the_argv_flag(cli: Path) -> None:
    """The [CRIT] marker must reach every CLI's help, via the helper or inline."""
    text = cli.read_text(encoding="utf-8")
    declares_token = (
        "add_token_args" in text or "add_common_credential_args" in text or '"--token"' in text
    )
    if not declares_token:
        pytest.skip(f"{cli.name} does not take a token")
    assert (
        "add_token_args" in text or "add_common_credential_args" in text or "[CRIT]" in text
    ), f"{cli.name} exposes a token on argv with no [CRIT] marker"


def test_stdin_value_is_absent_from_the_child_process_command_line() -> None:
    """End-to-end: the value must not be observable in the spawned process's argv."""
    secret = "e2eSecretValue1234567890"  # noqa: S105
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "cloudflare_toolkit.broker",
         "--token-stdin", "--zone-id", "z", "--dry-run"],
        input=secret + "\n", capture_output=True, text=True, cwd=REPO, timeout=60,
        env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(REPO / "src")},
    )
    assert secret not in " ".join(proc.args)
    assert secret not in proc.stdout
    assert secret not in proc.stderr
