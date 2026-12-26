"""cli/tunnel.py — `cft tunnel` noun: `list`, `create`, `ingress`, `set-ingress`, `token` verbs.

Remotely-managed Cloudflare Tunnels only. A tunnel is addressed by its exact name among the
account's live tunnels. The connector token is printed by `token` and nowhere else.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, cast

from cloudflare_toolkit._http import api_get, api_list, api_post, api_put, api_result
from cloudflare_toolkit.cli import _shared

_CATCH_ALL = {"service": "http_status:404"}
# S105 is a false positive: this names a flag in stderr copy, not a credential.
_NO_TOKEN = (
    "ERROR: no token available — provide --token/--token-stdin or store credentials first."  # noqa: S105
)


def register(subparsers: _shared.SubParsersAction) -> None:
    """Register the `tunnel` noun and its verbs on the top-level subparsers."""
    parser = subparsers.add_parser(
        "tunnel",
        name_line="cft tunnel - Cloudflare Tunnel create, ingress and token",
        what_when=(
            "Lists and creates remotely-managed tunnels, reads and replaces their "
            "ingress rules, and prints a connector token. Reach for this noun to "
            "publish a service through cloudflared."
        ),
        examples=["cft tunnel list --account-id <id>"],
    )
    verbs = parser.add_subparsers(dest="verb", required=True)

    listing = verbs.add_parser(
        "list",
        name_line="cft tunnel list - list an account's tunnels",
        what_when="Lists the live tunnels of an account: id, where configured, name.",
        examples=["cft tunnel list --account-id <id>"],
    )
    listing.add_argument(
        "--json", action="store_true", help="One JSON object per line (default: off)."
    )
    _add_common(listing, named=False)
    listing.set_defaults(func=_cmd_list)

    create = verbs.add_parser(
        "create",
        name_line="cft tunnel create - create a remotely-managed tunnel",
        what_when=(
            "Creates a tunnel configured in Cloudflare, with --yes, and prints its id. "
            "Refuses a name a live tunnel already has."
        ),
        examples=["cft tunnel create --account-id <id> --name web --yes"],
    )
    _shared.add_yes_arg(create)
    _add_common(create)
    create.set_defaults(func=_cmd_create)

    ingress = verbs.add_parser(
        "ingress",
        name_line="cft tunnel ingress - print a tunnel's ingress configuration",
        what_when="Prints the tunnel's current configuration as JSON. Read-only.",
        examples=["cft tunnel ingress --account-id <id> --name web"],
    )
    _add_common(ingress)
    ingress.set_defaults(func=_cmd_ingress)

    replace = verbs.add_parser(
        "set-ingress",
        name_line="cft tunnel set-ingress - replace a tunnel's ingress rules",
        what_when=(
            "Replaces the ingress rules. Prints the previous configuration first; keep "
            "it to roll back. --rule replaces the rule list and appends a 404 "
            "catch-all, keeping the other settings; it is refused when a current rule "
            "has originRequest or path. --config-file replaces the whole configuration."
        ),
        examples=[
            "cft tunnel set-ingress --account-id <id> --name web "
            "--rule app.example.com=http://app:8080 --dry-run",
            "cft tunnel set-ingress --account-id <id> --name web --config-file c.json --yes",
        ],
    )
    source = replace.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--rule",
        action="append",
        metavar="HOST=SERVICE",
        help="Ingress rule, in order (repeatable; default: none).",
    )
    source.add_argument(
        "--config-file",
        metavar="PATH",
        help='JSON configuration {"ingress": [...]} ending in a catch-all (default: none).',
    )
    _shared.add_yes_arg(replace)
    _add_common(replace)
    replace.set_defaults(func=_cmd_set_ingress)

    token = verbs.add_parser(
        "token",
        name_line="cft tunnel token - print a tunnel's connector token",
        what_when=(
            "Prints the secret `cloudflared tunnel run --token` takes, alone on stdout. "
            "Send it to a file only you can read or a secret store, not a log."
        ),
        examples=["(umask 077; cft tunnel token --account-id <id> --name web > tunnel.token)"],
    )
    _add_common(token)
    token.set_defaults(func=_cmd_token)


def _add_common(parser: argparse.ArgumentParser, *, named: bool = True) -> None:
    _shared.add_account_id_arg(parser)
    if named:
        parser.add_argument(
            "--name",
            required=True,
            metavar="NAME",
            help="Exact tunnel name (required, no default).",
        )
    _shared.add_common_credential_args(parser, purpose="CLOUDFLARE_API_TOKEN")


def _base(args: argparse.Namespace) -> str:
    return f"/accounts/{args.account_id}/cfd_tunnel"


def _find(token: str, args: argparse.Namespace) -> dict[str, Any] | None:
    rows = api_list(token, _base(args), {"is_deleted": "false", "name": args.name})
    return _shared.one_named([r for r in rows if not r.get("deleted_at")], args.name, "tunnel")


def _require(token: str, args: argparse.Namespace) -> dict[str, Any]:
    tunnel = _find(token, args)
    if tunnel is None:
        raise RuntimeError(f"no tunnel named {args.name!r}")
    return tunnel


def _config(token: str, args: argparse.Namespace, tunnel_id: str) -> dict[str, Any]:
    path = f"{_base(args)}/{tunnel_id}/configurations"
    result: dict[str, Any] = api_result(api_get(token, path), "tunnel configuration read") or {}
    config: dict[str, Any] = result.get("config") or {}
    return config


def _cmd_list(args: argparse.Namespace) -> int:
    token = _shared.resolve_cli_token(args)
    if token is None:
        print(_NO_TOKEN, file=sys.stderr)
        return _shared.EXIT_USAGE_ERROR
    for row in api_list(token, _base(args), {"is_deleted": "false"}):
        if args.json:
            print(json.dumps({k: row.get(k) for k in ("id", "name", "config_src", "status")}))
        else:
            print(f"{row.get('id')}\t{row.get('config_src')}\t{row.get('name')}")
    return _shared.EXIT_OK


def _cmd_create(args: argparse.Namespace) -> int:
    token = _shared.resolve_cli_token(args)
    if token is None:
        print(_NO_TOKEN, file=sys.stderr)
        return _shared.EXIT_USAGE_ERROR
    existing = _find(token, args)
    if existing is not None:
        print(f"ERROR: tunnel {args.name!r} already exists ({existing['id']})", file=sys.stderr)
        return _shared.EXIT_FAILURE
    stop = _shared.write_gate(args, f"create tunnel {args.name!r} in account {args.account_id}")
    if stop is not None:
        return stop
    body ={"name": args.name, "config_src": "cloudflare"}
    # The answer carries the connector token: print the id only.
    print(api_result(api_post(token, _base(args), body), "tunnel create")["id"])
    return _shared.EXIT_OK


def _cmd_ingress(args: argparse.Namespace) -> int:
    token = _shared.resolve_cli_token(args)
    if token is None:
        print(_NO_TOKEN, file=sys.stderr)
        return _shared.EXIT_USAGE_ERROR
    print(json.dumps(_config(token, args, _require(token, args)["id"]), indent=2))
    return _shared.EXIT_OK


def _rules(specs: list[str]) -> list[dict[str, str]]:
    rules: list[dict[str, str]] = []
    for spec in specs:
        host, _, service = spec.partition("=")
        if not host or not service:
            raise ValueError(f"--rule must be HOSTNAME=SERVICE, got {spec!r}")
        if any(rule["hostname"] == host for rule in rules):
            raise ValueError(f"--rule names {host!r} twice")
        rules.append({"hostname": host, "service": service})
    return rules


def _as_object(value: object) -> dict[str, Any]:
    """*value* if it is a JSON object, else an empty one (which every check below refuses)."""
    return cast(dict[str, Any], value) if isinstance(value, dict) else {}


def _check_ingress(config: object) -> None:
    """Refuse a configuration whose rules Cloudflare could not serve as written."""
    listed: object = _as_object(config).get("ingress")
    rules = cast(list[object], listed) if isinstance(listed, list) else []
    if not rules:
        raise ValueError('the configuration needs a non-empty "ingress" list')
    for number, item in enumerate(rules):
        rule = _as_object(item)
        if not rule.get("service"):
            raise ValueError(f'ingress rule {number} needs a "service"')
        # cloudflared reads the hostname `*` as no hostname at all.
        matcher = rule.get("hostname") not in (None, "", "*") or bool(rule.get("path"))
        if matcher == (number == len(rules) - 1):
            raise ValueError("the last ingress rule, and only it, must match everything")


def _cmd_set_ingress(args: argparse.Namespace) -> int:
    token = _shared.resolve_cli_token(args)
    if token is None:
        print(_NO_TOKEN, file=sys.stderr)
        return _shared.EXIT_USAGE_ERROR
    replacement: dict[str, Any]
    if args.config_file:
        replacement = json.loads(Path(args.config_file).read_text(encoding="utf-8"))
    else:
        replacement = {"ingress": [*_rules(args.rule), _CATCH_ALL]}
    _check_ingress(replacement)

    tunnel = _require(token, args)
    if tunnel.get("config_src") != "cloudflare":
        raise RuntimeError(f"tunnel {args.name!r} is locally managed; edit its own config file")
    current = _config(token, args, tunnel["id"])
    new = replacement if args.config_file else {**current, **replacement}
    print(f"previous configuration: {json.dumps(current)}")
    live: list[dict[str, Any]] = current.get("ingress") or []
    if args.rule and any(rule.get("originRequest") or rule.get("path") for rule in live):
        raise RuntimeError(
            "a current ingress rule has originRequest (which can hold an Access requirement) "
            "or path, and --rule would drop it; edit the configuration printed above and pass "
            "it with --config-file; nothing written"
        )
    if new == current:
        print("ingress already as requested; nothing written")
        return _shared.EXIT_OK
    stop = _shared.write_gate(
        args, f"replace the configuration of tunnel {args.name!r} with: {json.dumps(new)}"
    )
    if stop is not None:
        return stop
    path = f"{_base(args)}/{tunnel['id']}/configurations"
    api_result(api_put(token, path, {"config": new}), "tunnel configuration replace")
    print(f"configuration of tunnel {args.name!r} replaced")
    return _shared.EXIT_OK


def _cmd_token(args: argparse.Namespace) -> int:
    token = _shared.resolve_cli_token(args)
    if token is None:
        print(_NO_TOKEN, file=sys.stderr)
        return _shared.EXIT_USAGE_ERROR
    path = f"{_base(args)}/{_require(token, args)['id']}/token"
    secret = api_result(api_get(token, path), "tunnel token read")
    if not isinstance(secret, str) or not secret:
        # Never quote the answer: whatever it is, it may hold the token.
        raise RuntimeError("tunnel token read failed: unexpected answer")
    print(secret)
    return _shared.EXIT_OK
