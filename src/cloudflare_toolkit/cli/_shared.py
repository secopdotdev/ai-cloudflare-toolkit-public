"""cli/_shared.py — the contract every `cft` noun module builds against.

Exit code constants, the shared credential-arg wiring, `resolve_cli_token()`, the
`NAME`/`usage:`/`WHAT/WHEN`/`options:`/`examples:` help formatter, and
`discover_noun_modules()`. No noun module may hand-roll any of these — they exist
here exactly once so every noun/verb in the package shares one contract.
"""
from __future__ import annotations

import argparse
import os
import pkgutil
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any, NoReturn

from cloudflare_toolkit._token_input import add_token_args, resolve_token
from cloudflare_toolkit.cred_store import CredBroker, CredStore, keyring_hint, value_problem

#: The type `argparse.ArgumentParser.add_subparsers()` returns. The underlying class
#: is genuinely private in typeshed (leading underscore) with no public alternative --
#: defined once here, as a PEP 695 `type` statement (lazily evaluated, so the
#: subscript on the right-hand side never runs at import time -- the real class does
#: not support `__class_getitem__`), so every noun module writes a plain,
#: publicly-named annotation instead of re-deriving this same private-symbol
#: workaround itself. Parameterized with `Any` rather than `argparse.ArgumentParser`
#: because the generic is invariant: `add_subparsers()` called on a `_StdArgumentParser`
#: instance actually returns `_SubParsersAction[_StdArgumentParser]`, which would not
#: be assignable to a `_SubParsersAction[ArgumentParser]`-typed alias.
type SubParsersAction = argparse._SubParsersAction[Any]  # pyright: ignore[reportPrivateUsage]  # noqa: SLF001

#: EXIT_OK for success, EXIT_FAILURE for an operational failure (API error, failed
#: check/audit), EXIT_USAGE_ERROR for bad args, a write without `--yes` or no token
#: available. `cft token audit`, `cft posture report` and `cft ip freshness` also use
#: EXIT_USAGE_ERROR when an error stops them from judging, and `cft certmanager preflight` when
#: it cannot show that challenges would work. `cft tls apply` additionally exits 3
#: (`origin_tls.EXIT_PENDING`: plan not approved, nothing written), passed through untouched.
EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_USAGE_ERROR = 2


def add_common_credential_args(
    parser: argparse.ArgumentParser,
    *,
    purpose: str,
    default_note: str = "use the stored value",
) -> None:
    """Register the one credential-arg contract every credential-needing verb uses.

    Wires `--store`/`--env-path`/`--dry-run` (via `CredBroker.add_store_args`) and
    `--token`/`--token-stdin` (via `add_token_args`). No noun module may hand-roll
    its own `--token` flag or positional token argument.
    """
    CredBroker.add_store_args(parser)
    add_token_args(parser, purpose=purpose, default_note=default_note)


def add_yes_arg(parser: argparse.ArgumentParser) -> None:
    """Register `--yes`, the confirmation a destructive or access-changing write needs."""
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Confirm the write; without it (or --dry-run) nothing is sent (default: off).",
    )


def write_gate(args: argparse.Namespace, action: str) -> int | None:
    """Return the exit code when the write *action* must not be sent, else `None`."""
    if args.dry_run:
        print(f"[dry-run] would {action}")
        return EXIT_OK
    if not args.yes:
        print(f"ERROR: nothing written; pass --yes to {action}", file=sys.stderr)
        return EXIT_USAGE_ERROR
    return None


def path_id(value: str) -> str:
    """argparse type for an id placed in an API path."""
    if not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise argparse.ArgumentTypeError(f"not a Cloudflare id: {value!r}")
    return value


def add_account_id_arg(parser: argparse.ArgumentParser, *, required: bool = True) -> None:
    """Register `--account-id`."""
    parser.add_argument(
        "--account-id",
        type=path_id,
        required=required,
        metavar="ID",
        help="Cloudflare account id "
        + ("(required, no default)." if required else "of an account-owned token (default: none)."),
    )


def one_named(items: list[dict[str, Any]], name: str, what: str) -> dict[str, Any] | None:
    """The one item called exactly *name*, or `None`; several of them is an error."""
    found = [item for item in items if item.get("name") == name]
    if len(found) > 1:
        ids = ", ".join(str(item.get("id")) for item in found)
        raise RuntimeError(f"{len(found)} {what}s are named {name!r} ({ids}); nothing written")
    return found[0] if found else None


def build_read_store(args: argparse.Namespace, service_name: str) -> CredStore | None:
    """Build the credential store for *reading* a token, also under `--dry-run`.

    `CredBroker.build_store` returns `None` on `--dry-run` so nothing gets stored; a dry
    run still has to read the token it would have used.
    """
    return CredBroker.build_store(
        argparse.Namespace(**{**vars(args), "dry_run": False}), service_name
    )


def resolve_cli_token(
    args: argparse.Namespace,
    service_name: str = "cloudflare",
    token_keys: Sequence[str] = ("CLOUDFLARE_API_TOKEN",),
) -> str | None:
    """Resolve a Cloudflare API token from argv/stdin first, else the credential store.

    No caching across calls -- every invocation resolves fresh.

    Returns:
        The resolved token, or `None` if no source produced one. A store that cannot be
        built or read is reported on stderr, so it is not mistaken for an empty one.
    """
    try:
        token = resolve_token(args)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return None
    if token is not None:
        return usable_token("the --token value", token)
    try:
        store = build_read_store(args, service_name)
        if store is None:
            return None
        for key in token_keys:
            value = store.retrieve(key)
            if value:
                return usable_token(key, value)
        if hint := keyring_hint(args.store, args.env_path):
            print(hint, file=sys.stderr)
    except (ValueError, RuntimeError) as exc:  # RuntimeError: the backend refused
        print(f"ERROR: credential store unavailable: {exc}", file=sys.stderr)
    return None


def usable_token(name: str, value: str) -> str | None:
    """Return *value*, or report on stderr why it cannot be sent and return `None`.

    Checked here because `urllib` rejects such a header with a message quoting it in full.
    """
    problem = value_problem(name, value)
    if problem:
        print(f"ERROR: {problem}", file=sys.stderr)
        return None
    return value


def discover_noun_modules() -> list[str]:
    """Return every `cft` noun module name, sorted so `--help` ordering is deterministic."""
    pkg_dir = Path(__file__).resolve().parent
    names = [
        info.name
        for info in pkgutil.iter_modules([str(pkg_dir)])
        if not info.name.startswith("_")
    ]
    return sorted(names)


class SafeArgumentParser(argparse.ArgumentParser):
    """An `ArgumentParser` whose error messages do not repeat what was typed.

    argparse quotes the offending words on stderr, so a token typed after `--token-stdin`, or
    given to a verb that takes none, would reach terminal and CI logs.
    """

    def error(self, message: str) -> NoReturn:
        unknown = "unrecognized arguments: "
        if message.startswith(unknown):
            # Only what has the shape of a long option name; a token has capitals or digits.
            names = [
                name
                for name in (w.split("=", 1)[0] for w in message[len(unknown) :].split())
                if re.fullmatch(r"--[a-z][a-z-]{0,30}", name)
            ]
            message = " ".join([unknown + "(values not shown)", *names])
        message = re.sub(r"(ignored explicit argument) .*", r"\1", message, flags=re.DOTALL)
        message = re.sub(r"(ambiguous option: --[a-z-]*)=\S*", r"\1", message)
        # Every other message quotes the value; a short one cannot be a token.
        message = re.sub(r"(['\"])(?:(?!\1).){20,}\1", "'<not shown>'", message)
        super().error(message)


class _StdArgumentParser(SafeArgumentParser):
    """`argparse.ArgumentParser` rendering the CLI help standard.

    Section order: `NAME`, `usage:`, `WHAT/WHEN`, the normal argparse `options:`
    section (unmodified), `examples:`. Section-heading words are colorized only
    when stdout is a real terminal and `NO_COLOR` is unset -- never body text, and
    section grouping never changes based on color.

    `name_line`/`what_when`/`examples` are required keyword-only constructor
    params with no default, so a templated call site is a construction-time error,
    not a silent copy-paste. `add_subparsers()` on an instance of this class
    defaults `parser_class` to `type(self)`, so every noun/verb subparser built
    off a `_StdArgumentParser` inherits this same formatter automatically.
    """

    def __init__(
        self,
        *args: Any,  # noqa: ANN401 -- forwards argparse.ArgumentParser's own *args: Any
        name_line: str,
        what_when: str,
        examples: list[str],
        **kwargs: Any,  # noqa: ANN401 -- forwards argparse.ArgumentParser's own **kwargs: Any
    ) -> None:
        if len(name_line) > 72:
            raise ValueError(f"name_line exceeds 72 characters: {name_line!r}")
        super().__init__(*args, **kwargs)
        self.name_line = name_line
        self.what_when = what_when
        self.examples = examples

    def _heading(self, word: str) -> str:
        show_color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
        return f"\033[1m{word}\033[0m" if show_color else word

    def format_help(self) -> str:  # noqa: ANN101 -- overriding stdlib signature exactly
        usage_formatter = self._get_formatter()
        usage_formatter.add_usage(
            self.usage, self._actions, self._mutually_exclusive_groups
        )
        usage_text = usage_formatter.format_help().strip()
        if usage_text.startswith("usage:"):
            usage_text = usage_text[len("usage:") :].strip()

        groups_formatter = self._get_formatter()
        groups_formatter.add_text(self.description)
        for action_group in self._action_groups:
            groups_formatter.start_section(action_group.title)
            groups_formatter.add_text(action_group.description)
            groups_formatter.add_arguments(action_group._group_actions)  # noqa: SLF001
            groups_formatter.end_section()
        groups_formatter.add_text(self.epilog)
        groups_text = groups_formatter.format_help().strip("\n")

        lines = [
            self._heading("NAME"),
            f"    {self.name_line}",
            "",
            self._heading("usage:"),
            f"    {usage_text}",
            "",
            self._heading("WHAT/WHEN"),
            f"    {self.what_when}",
            "",
            groups_text,
            "",
            self._heading("examples:"),
        ]
        lines.extend(f"    {example}" for example in self.examples)
        return "\n".join(lines) + "\n"


def make_std_parser(
    *,
    name_line: str,
    what_when: str,
    examples: list[str],
    **kwargs: Any,  # noqa: ANN401 -- forwards argparse.ArgumentParser's own **kwargs: Any
) -> _StdArgumentParser:
    """Build a top-level `_StdArgumentParser` (the CLI help-standard formatter).

    The only supported way to construct one from outside this module -- every
    subparser built off the result inherits the same class automatically (see the
    class docstring), so no noun/verb module ever needs to reference the class
    itself, only `add_parser(...)`/`add_subparsers(...)` on the parser it returns.
    """
    return _StdArgumentParser(name_line=name_line, what_when=what_when, examples=examples, **kwargs)
