"""Shared argv-safe token input for every CLI in this package.

A bare `--token TOKEN` puts the credential on the process command line, readable through
`ps`, shell history, service logs, agent transcripts and crash telemetry. The flag pair and
its resolution live here, once, and each CLI wires them in.

`--token` is kept on purpose. It is the only way to seed an empty credential store, and
some callers are non-interactive scripts with no stdin to spare. It warns rather than
blocks, and carries the marker on its own help line.
"""
from __future__ import annotations

import argparse
import sys

#: Rendered on the `--token` help line itself, not only in prose above it. A reader
#: scanning the option list must see the warning at the flag they are choosing from.
ARGV_EXPOSURE_WARNING = (
    "[CRIT] value is visible on argv — readable via ps, shell history, and crash "
    "telemetry. [AGENT] use --token-stdin instead."
)

_STDERR_WARNING = (
    "WARNING: --token exposes the value on argv (visible to ps, shell history, "
    "and crash telemetry). Prefer --token-stdin."
)


def add_token_args(
    parser: argparse.ArgumentParser,
    *,
    purpose: str = "CLOUDFLARE_API_TOKEN",
    default_note: str = "use the stored value",
) -> None:
    """Register the argv-safe token flag pair on `parser`.

    `purpose` names what the token is for, and `default_note` what happens without one,
    so each CLI's help reads correctly rather than sharing one templated string.
    """
    parser.add_argument(
        "--token-stdin", action="store_true",
        help=f"Read the {purpose} value from stdin (default: off). "
             "Preferred over --token: the value never reaches argv.",
    )
    parser.add_argument(
        "--token", default=None, metavar="TOKEN",
        help=f"{purpose} value (default: {default_note}). {ARGV_EXPOSURE_WARNING}",
    )


def resolve_token(args: argparse.Namespace, *, warn: bool = True) -> str | None:
    """Return the supplied token, preferring the argv-free stdin path.

    Rejects the two input sources being combined rather than silently picking one --
    a caller that passed both has an ambiguous intent, and guessing which they meant
    is how a stale value gets used in place of a fresh one.

    Raises ValueError on ambiguous or empty input. Returns None when neither flag was
    given, which every caller treats as "fall back to the credential store".
    """
    if getattr(args, "token_stdin", False):
        if args.token is not None:
            raise ValueError("--token and --token-stdin are mutually exclusive.")
        value = sys.stdin.readline().strip()
        if not value:
            raise ValueError("--token-stdin was given but stdin supplied no value.")
        return value
    # `--token "$UNSET"` must not fall back to the stored, often broader, token.
    if args.token == "":
        raise ValueError("--token was given an empty value.")
    if args.token is not None and warn:
        print(_STDERR_WARNING, file=sys.stderr)
    token: str | None = args.token
    return token
