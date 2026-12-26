# ruff: noqa: S101  (assert is the pytest assertion idiom — S101 is a test-file false positive)
"""This package is not on PyPI, so whoever registers the name there would be installed by a
command that names it. Every install line in the shipped files must install from a checkout."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_INSTALL = re.compile(
    r"(?:pip[x3]?\s+install|uv\s+add|uv\s+tool\s+install)\s+([^`\n]*)", re.IGNORECASE
)
_NAME = re.compile(r"cloudflare[-_.]toolkit", re.IGNORECASE)
_CONTINUATION = re.compile(r"\\\r?\n[ \t]*")
_GLOBS = (
    "*.md",
    "docs/**/*",
    "src/**/*",
    "examples/**/*",
    "templates/**/*",
    ".claude/skills/**/*",
    ".github/**/*",
)
_SUFFIXES = {".md", ".py", ".sh", ".yml", ".caddy", ".txt"}


def _installs(text: str) -> list[str]:
    """The arguments of every install command in *text*."""
    return _INSTALL.findall(_CONTINUATION.sub(" ", text))


def _sources() -> list[Path]:
    return sorted(
        {p for g in _GLOBS for p in _ROOT.glob(g) if p.is_file() and p.suffix in _SUFFIXES}
    )


@pytest.mark.parametrize(
    "text",
    [
        "pip install ai-cloudflare-toolkit",
        "pip install \\\n    ai-cloudflare-toolkit",
        "pip install -U \\\r\n  cloudflare-toolkit",
        "pip install ai_cloudflare_toolkit",
        "PIP Install AI-Cloudflare-Toolkit",
        "pip3 install ai.cloudflare.toolkit",
        "uv add ai-cloudflare-toolkit",
        "uv pip install ai-cloudflare-toolkit",
        "uv tool install ai-cloudflare-toolkit",
        'pipx install "ai-cloudflare-toolkit[keyring]"',
    ],
)
def test_an_install_by_name_is_flagged(text: str) -> None:
    assert [a for a in _installs(text) if _NAME.search(a)]


@pytest.mark.parametrize(
    "text",
    ["pip install .", 'pip install ".[keyring]"', "pip install -e .[dev]", "pip install keyring"],
)
def test_a_checkout_or_other_package_install_is_not_flagged(text: str) -> None:
    assert not [a for a in _installs(text) if _NAME.search(a)]


@pytest.mark.parametrize(
    "name",
    [
        "README.md",
        "AGENTS.md",
        "CLAUDE.md",
        ".claude/skills/cloudflare-toolkit/SKILL.md",
        ".github/workflows/ci.yml",
        "docs/automation-quickstart.md",
        "examples/README.md",
        "src/cloudflare_toolkit/cred_store.py",
    ],
)
def test_the_file_is_read(name: str) -> None:
    assert _ROOT / name in _sources()


def test_no_install_line_names_this_package() -> None:
    found = [
        (path.relative_to(_ROOT).as_posix(), args)
        for path in _sources()
        for args in _installs(path.read_text(encoding="utf-8"))
    ]

    assert any(name == "README.md" for name, _ in found), "the README has no install line"
    assert [(n, a) for n, a in found if _NAME.search(a)] == []
