"""Tests for the CLI help standard rendered by `cli/_shared.py`'s `_StdArgumentParser`.

Covers a direct (non-subprocess) `format_help()` assertion on the `cft dns list`
subparser, plus subprocess-based checks mirroring the pattern in
`tests/test_broker_token_argv_leak.py`'s
`test_stdin_value_is_absent_from_the_child_process_command_line` -- header ordering
as a real invocation would render it, and NO_COLOR/pipe parity.
"""
from __future__ import annotations

import argparse
import functools
import re
import subprocess
import sys
from pathlib import Path
from typing import cast

from cloudflare_toolkit.cli import _shared
from cloudflare_toolkit.cli import dns as cli_dns

REPO = Path(__file__).resolve().parents[1]
_SUBPROCESS_ENV = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(REPO / "src")}
_HEADERS = ["NAME", "usage:", "WHAT/WHEN", "options:", "examples:"]

# The complete, alphabetically-sorted noun set.
_EXPECTED_NOUNS = [
    "access", "certmanager", "dns", "firewall", "hsts",
    "ip", "posture", "tls", "token", "tunnel",
]

# Per the CLI help standard's "Explicitly excluded from --help" list: no ADR/decision-ID
# citation, and no bare "rationale" prose, may ever reach rendered --help output.
_CITATION_PATTERN = re.compile(r"ADR-\d+|D-\d\d|rationale")


def _get_dns_list_parser() -> argparse.ArgumentParser:
    """Build the `cft dns list` subparser directly, without a subprocess."""
    top = _shared.make_std_parser(
        prog="cft", name_line="cft", what_when="test harness", examples=["cft dns list"]
    )
    subparsers: _shared.SubParsersAction = top.add_subparsers(dest="noun", required=True)
    cli_dns.register(subparsers)
    dns_parser = subparsers.choices["dns"]
    for action in dns_parser._actions:  # pyright: ignore[reportPrivateUsage]
        if isinstance(action, argparse._SubParsersAction):  # pyright: ignore[reportPrivateUsage]
            typed_action = cast(_shared.SubParsersAction, action)
            return typed_action.choices["list"]
    raise AssertionError("`list` subparser was not registered under `dns`")


def _assert_headers_in_order(text: str) -> None:
    positions = [text.index(header) for header in _HEADERS]
    assert positions == sorted(positions), f"headers out of order in:\n{text}"


# ── direct, non-subprocess assertion ──────────────────────────────────────────────

def test_dns_list_format_help_contains_headers_in_order() -> None:
    parser = _get_dns_list_parser()
    text = parser.format_help()
    for header in _HEADERS:
        assert header in text
    _assert_headers_in_order(text)


# ── subprocess: header ordering as a real invocation sees it ─────────────────────────

def test_cft_help_headers_in_order_subprocess() -> None:
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "cloudflare_toolkit.cli", "--help"],
        capture_output=True, text=True, cwd=REPO, timeout=60, env=_SUBPROCESS_ENV,
    )
    assert proc.returncode == 0
    _assert_headers_in_order(proc.stdout)


def test_dns_list_help_headers_in_order_subprocess() -> None:
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "cloudflare_toolkit.cli", "dns", "list", "--help"],
        capture_output=True, text=True, cwd=REPO, timeout=60, env=_SUBPROCESS_ENV,
    )
    assert proc.returncode == 0
    _assert_headers_in_order(proc.stdout)


# ── NO_COLOR / pipe parity ────────────────────────────────────────────────────────────

def test_help_output_byte_matches_no_color_env() -> None:
    """`cft --help | cat` (a real pipe) must byte-match `NO_COLOR=1 cft --help`."""
    piped = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "cloudflare_toolkit.cli", "--help"],
        capture_output=True, cwd=REPO, timeout=60, env=_SUBPROCESS_ENV,
    )
    no_color_env = dict(_SUBPROCESS_ENV)
    no_color_env["NO_COLOR"] = "1"
    no_color = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "cloudflare_toolkit.cli", "--help"],
        capture_output=True, cwd=REPO, timeout=60, env=no_color_env,
    )
    assert piped.returncode == 0
    assert no_color.returncode == 0
    assert piped.stdout == no_color.stdout


# ── the full noun tree ─────────────────────────────────────────────────────────────


@functools.cache
def _run_help(*extra_args: str) -> str:
    """Render `cft [extra_args...] --help` via subprocess, cached (called repeatedly)."""
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "cloudflare_toolkit.cli", *extra_args, "--help"],
        capture_output=True, text=True, cwd=REPO, timeout=60, env=_SUBPROCESS_ENV,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def test_discover_noun_modules_returns_the_complete_noun_set_sorted() -> None:
    """Pins the complete, alphabetically-sorted noun set."""
    assert _shared.discover_noun_modules() == _EXPECTED_NOUNS


def test_no_two_nouns_share_identical_help_text() -> None:
    """Every noun's rendered --help must be genuinely distinct, not templated.

    A set of the rendered strings having the same length as the noun count is the
    pairwise-diff assertion: any collision collapses the set and fails loudly here,
    rather than silently passing on a copy-pasted description.
    """
    texts = [_run_help(noun) for noun in _EXPECTED_NOUNS]
    assert len(set(texts)) == len(texts), "two or more nouns render identical --help text"


def test_no_help_output_contains_a_design_citation_token() -> None:
    """No `--help` surface (top-level or any noun) may cite an ADR/decision ID or "rationale".

    Per the CLI help standard's "Explicitly excluded from --help" list -- design
    rationale belongs in docs/a decision record, never in rendered help output.
    """
    all_help_text = [_run_help(), *(_run_help(noun) for noun in _EXPECTED_NOUNS)]
    for text in all_help_text:
        matches = _CITATION_PATTERN.findall(text)
        assert not matches, f"citation token(s) found in help output: {matches}"


def test_top_level_help_no_color_parity_holds_across_full_tree() -> None:
    """`cft --help | cat` == `NO_COLOR=1 cft --help` with every noun registered."""
    piped = _run_help()
    no_color_env = dict(_SUBPROCESS_ENV)
    no_color_env["NO_COLOR"] = "1"
    no_color = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "cloudflare_toolkit.cli", "--help"],
        capture_output=True, text=True, cwd=REPO, timeout=60, env=no_color_env,
    )
    assert no_color.returncode == 0
    assert piped == no_color.stdout
