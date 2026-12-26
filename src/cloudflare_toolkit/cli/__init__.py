"""cloudflare_toolkit.cli — the `cft` console-script entry point.

Noun/verb dispatch: `cft <noun> <verb> [options]`. Every noun module under this
package registers itself via `register(subparsers)`; see `_shared.py` for the
credential-arg, exit-code, and help-format contracts every noun module builds on.
"""
from __future__ import annotations

import http.client
import importlib
import importlib.metadata
import sys
import urllib.error

from cloudflare_toolkit.cli import _shared


def _version() -> str:
    try:
        return importlib.metadata.version("ai-cloudflare-toolkit")
    except importlib.metadata.PackageNotFoundError:
        return "unknown (not installed)"  # running from a bare checkout


def main(argv: list[str] | None = None) -> int:
    """`cft` entry point: build the parser, dispatch to the selected verb, return an exit code."""
    parser = _shared.make_std_parser(
        prog="cft",
        name_line="cft - scripted, credential-safe Cloudflare zone/DNS/firewall ops",
        what_when=(
            "Standardized entry point wrapping ai-cloudflare-toolkit's library functions "
            "as noun/verb subcommands."
        ),
        examples=[
            "cft dns list --fqdn example.com",
            "cft --version",
        ],
    )
    parser.add_argument(
        "--version",
        action="version",
        version="%(prog)s " + _version(),
    )
    subparsers = parser.add_subparsers(dest="noun", required=True)

    for name in _shared.discover_noun_modules():
        module = importlib.import_module(f"cloudflare_toolkit.cli.{name}")
        module.register(subparsers)

    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (
        RuntimeError,
        ValueError,
        urllib.error.URLError,
        OSError,
        KeyError,
        http.client.HTTPException,  # e.g. a space in a name (`InvalidURL`)
    ) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return _shared.EXIT_FAILURE


if __name__ == "__main__":
    sys.exit(main())
