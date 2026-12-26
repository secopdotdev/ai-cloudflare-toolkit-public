"""cli/access.py — `cft access` noun: Access applications and reusable (account) policies.

Applications and policies are addressed by exact name; several of one name are refused. Policies
are the account-level reusable ones: Cloudflare deprecated the app-scoped policy endpoints, so a
policy created inside one application shows in `app-show` but no policy verb here edits it.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, cast

from cloudflare_toolkit._http import api_delete, api_get, api_list, api_post, api_put, api_result
from cloudflare_toolkit.cli import _shared

# S105 is a false positive: this names a flag in stderr copy, not a credential.
_NO_TOKEN = (
    "ERROR: no token available — provide --token/--token-stdin or store credentials first."  # noqa: S105
)
_DECISIONS = ("allow", "deny", "non_identity", "bypass")
_RULE_SETS = ("include", "require", "exclude")
#: Fields `GET` returns on an application that the server owns, so a `PUT` must not echo them.
_APP_SERVER_FIELDS = ("id", "uid", "aud", "created_at", "updated_at")
#: Fields the reusable-policy `PUT` accepts; anything else in a `GET` answer is not sent back.
_POLICY_FIELDS = (
    "name", "decision", *_RULE_SETS, "approval_groups", "approval_required", "connection_rules",
    "isolation_required", "mfa_config", "policy_resolution_account_id",
    "purpose_justification_prompt", "purpose_justification_required", "session_duration",
)
#: Fields `GET` returns on a reusable policy that the server owns.
_POLICY_SERVER_FIELDS = ("id", "created_at", "updated_at", "app_count", "reusable", "account_id")
#: Keys whose values are never printed: SCIM and SaaS application credentials.
_SECRET_KEYS = ("token", "password", "client_secret")


def register(subparsers: _shared.SubParsersAction) -> None:
    """Register the `access` noun and its verbs on the top-level subparsers."""
    parser = subparsers.add_parser(
        "access",
        name_line="cft access - Cloudflare Access applications and policies",
        what_when=(
            "Lists, creates and deletes self-hosted Access applications and reusable "
            "Access policies, and attaches a policy to an application. Reach for this "
            "noun to decide who may reach a published hostname."
        ),
        examples=["cft access app-list --account-id <id>"],
    )
    verbs = parser.add_subparsers(dest="verb", required=True)

    apps = verbs.add_parser(
        "app-list",
        name_line="cft access app-list - list Access applications",
        what_when="Lists an account's applications: id, domain, name. Read-only.",
        examples=["cft access app-list --account-id <id>"],
    )
    apps.add_argument("--json", action="store_true", help="One object per line (default: off).")
    _finish(apps, _cmd_app_list, named=False, write=False)

    show = verbs.add_parser(
        "app-show",
        name_line="cft access app-show - print one Access application",
        what_when="Prints the application, with its policies, as JSON. Read-only.",
        examples=["cft access app-show --account-id <id> --name site"],
    )
    _finish(show, _cmd_app_show, write=False)

    create = verbs.add_parser(
        "app-create",
        name_line="cft access app-create - create a self-hosted application",
        what_when=(
            "Puts Access in front of a hostname and prints the application id. With no "
            "--policy nobody is allowed in. Refuses a taken name or domain."
        ),
        examples=[
            "cft access app-create --account-id <id> --name site "
            "--domain site.example.com --policy staff --yes",
        ],
    )
    create.add_argument(
        "--domain", required=True, metavar="HOST", help="Protected hostname (required, no default)."
    )
    create.add_argument(
        "--session-duration", default="24h", metavar="TIME", help="Session length (default: 24h)."
    )
    create.add_argument(
        "--allowed-idp",
        action="append",
        metavar="ID",
        help="Identity provider id offered at login (repeatable; default: all).",
    )
    create.add_argument(
        "--policy",
        action="append",
        metavar="NAME",
        help="Reusable policy to attach, in precedence order (repeatable; default: none).",
    )
    _finish(create, _cmd_app_create)

    attach = verbs.add_parser(
        "app-attach-policy",
        name_line="cft access app-attach-policy - add a policy to an application",
        what_when=(
            "Appends a reusable policy to an application, last in precedence, by sending "
            "the application back with one more policy link. Refuses an application "
            "that has app-scoped policies."
        ),
        examples=[
            "cft access app-attach-policy --account-id <id> --name site --policy staff --yes"
        ],
    )
    attach.add_argument(
        "--policy",
        required=True,
        metavar="NAME",
        help="Reusable policy name (required, no default).",
    )
    _finish(attach, _cmd_app_attach)

    app_delete = verbs.add_parser(
        "app-delete",
        name_line="cft access app-delete - delete an Access application",
        what_when=(
            "Deletes the application with that exact name, which removes Access from its "
            "hostname. Prints it first."
        ),
        examples=["cft access app-delete --account-id <id> --name site --yes"],
    )
    _finish(app_delete, _cmd_app_delete)

    policies = verbs.add_parser(
        "policy-list",
        name_line="cft access policy-list - list reusable Access policies",
        what_when="Lists policies: id, decision, applications using it, name. Read-only.",
        examples=["cft access policy-list --account-id <id>"],
    )
    policies.add_argument("--json", action="store_true", help="One object per line (default: off).")
    _finish(policies, _cmd_policy_list, named=False, write=False)

    policy_create = verbs.add_parser(
        "policy-create",
        name_line="cft access policy-create - create a reusable Access policy",
        what_when="Creates a policy and prints its id. Needs at least one include rule.",
        examples=[
            "cft access policy-create --account-id <id> --name staff "
            "--include-email a@example.com --yes",
        ],
    )
    _add_rule_args(policy_create, default_decision="allow")
    _finish(policy_create, _cmd_policy_create)

    policy_update = verbs.add_parser(
        "policy-update",
        name_line="cft access policy-update - change a reusable Access policy",
        what_when=(
            "Changes the decision or rules of a policy, in every application using it. "
            "A rule list you give replaces that list; the others are kept. Prints the "
            "previous policy first."
        ),
        examples=[
            "cft access policy-update --account-id <id> --name staff "
            "--include-email b@example.com --yes",
        ],
    )
    _add_rule_args(policy_update, default_decision=None)
    _finish(policy_update, _cmd_policy_update)

    policy_delete = verbs.add_parser(
        "policy-delete",
        name_line="cft access policy-delete - delete a reusable Access policy",
        what_when="Deletes the policy with that exact name. Prints it first.",
        examples=["cft access policy-delete --account-id <id> --name staff --yes"],
    )
    _finish(policy_delete, _cmd_policy_delete)


def _add_rule_args(parser: argparse.ArgumentParser, *, default_decision: str | None) -> None:
    parser.add_argument(
        "--decision",
        choices=_DECISIONS,
        default=default_decision,
        help=f"What the policy does (default: {default_decision or 'unchanged'}).",
    )
    parser.add_argument(
        "--include-email",
        action="append",
        metavar="EMAIL",
        help="Include rule for one email address (repeatable; default: none).",
    )
    parser.add_argument(
        "--require-login-method",
        action="append",
        metavar="IDP_ID",
        help="Require rule for one identity provider (repeatable; default: none).",
    )
    parser.add_argument(
        "--rules-file",
        metavar="PATH",
        help="JSON with include/require/exclude rule lists, for other rule types (default: none).",
    )


def _finish(
    parser: argparse.ArgumentParser,
    func: Any,  # noqa: ANN401 -- a verb handler
    *,
    named: bool = True,
    write: bool = True,
) -> None:
    _shared.add_account_id_arg(parser)
    if named:
        parser.add_argument(
            "--name", required=True, metavar="NAME", help="Exact name (required, no default)."
        )
    if write:
        _shared.add_yes_arg(parser)
    _shared.add_common_credential_args(parser, purpose="CLOUDFLARE_API_TOKEN")
    parser.set_defaults(func=_with_token(func))


def _with_token(func: Any) -> Any:  # noqa: ANN401 -- wraps a verb handler
    def run(args: argparse.Namespace) -> int:
        token = _shared.resolve_cli_token(args)
        if token is None:
            print(_NO_TOKEN, file=sys.stderr)
            return _shared.EXIT_USAGE_ERROR
        return int(func(token, args))

    return run


def _url(args: argparse.Namespace, kind: str, item_id: str = "") -> str:
    base = f"/accounts/{args.account_id}/access/{kind}"
    return f"{base}/{item_id}" if item_id else base


def _require(token: str, args: argparse.Namespace, kind: str, name: str) -> dict[str, Any]:
    what = "application" if kind == "apps" else "policy"
    item = _shared.one_named(api_list(token, _url(args, kind)), name, what)
    if item is None:
        raise RuntimeError(f"no {what} named {name!r}; nothing written")
    return item


def _get(token: str, args: argparse.Namespace, kind: str, name: str) -> dict[str, Any]:
    """The full object with exactly this name."""
    item_id = _require(token, args, kind, name)["id"]
    return api_result(api_get(token, _url(args, kind, item_id)), f"read of {name!r}")


def _cmd_app_list(token: str, args: argparse.Namespace) -> int:
    for app in api_list(token, _url(args, "apps")):
        if args.json:
            print(json.dumps({k: app.get(k) for k in ("id", "name", "domain", "type", "aud")}))
        else:
            print(f"{app.get('id')}\t{app.get('domain')}\t{app.get('name')}")
    return _shared.EXIT_OK


def _masked(value: Any) -> Any:  # noqa: ANN401 -- any JSON value
    """A copy of *value* with every secret replaced, for printing only."""
    if isinstance(value, dict):
        fields = cast(dict[str, Any], value)
        return {
            k: "***" if k in _SECRET_KEYS and v else _masked(v) for k, v in fields.items()
        }
    if isinstance(value, list):
        return [_masked(v) for v in cast(list[Any], value)]
    return value


def _cmd_app_show(token: str, args: argparse.Namespace) -> int:
    print(json.dumps(_masked(_get(token, args, "apps", args.name)), indent=2))
    return _shared.EXIT_OK


def _protected_names(app: dict[str, Any]) -> set[str]:
    """Every name the application protects: `domain`, `self_hosted_domains`, `destinations`."""
    names: list[Any] = [app.get("domain"), *(app.get("self_hosted_domains") or [])]
    destinations: list[dict[str, Any]] = app.get("destinations") or []
    names += [d.get(key) for d in destinations for key in ("uri", "hostname")]
    return {str(name).lower() for name in names if name}


def _cmd_app_create(token: str, args: argparse.Namespace) -> int:
    for app in api_list(token, _url(args, "apps")):
        if app.get("name") == args.name or args.domain.lower() in _protected_names(app):
            raise RuntimeError(
                f"application {app.get('name')!r} ({app.get('id')}) already has that name "
                "or domain; nothing written"
            )
    body: dict[str, Any] = {
        "name": args.name,
        "domain": args.domain,
        "type": "self_hosted",
        "session_duration": args.session_duration,
    }
    if args.allowed_idp:
        body["allowed_idps"] = args.allowed_idp
    if args.policy:
        body["policies"] = [
            {"id": _require(token, args, "policies", name)["id"], "precedence": number}
            for number, name in enumerate(args.policy, start=1)
        ]
    stop = _shared.write_gate(args, f"create application: {json.dumps(body)}")
    if stop is not None:
        return stop
    print(api_result(api_post(token, _url(args, "apps"), body), "application create")["id"])
    return _shared.EXIT_OK


def _cmd_app_attach(token: str, args: argparse.Namespace) -> int:
    """Append a reusable policy link to the application.

    An embedded policy counts as app-scoped only when it says `reusable: false`. The live shape
    of embedded policies is unverified: the published schema does not list `reusable` on them.
    """
    app = _get(token, args, "apps", args.name)
    policy_id = _require(token, args, "policies", args.policy)["id"]
    attached: list[dict[str, Any]] = app.get("policies") or []
    if any(p.get("reusable") is False for p in attached):
        raise RuntimeError(
            f"application {args.name!r} has app-scoped policies, which cannot be mixed with "
            "reusable ones; nothing written"
        )
    if any(p.get("id") == policy_id for p in attached):
        print(f"policy {args.policy!r} is already attached to {args.name!r}")
        return _shared.EXIT_OK
    links = [
        {"id": p["id"], "precedence": p.get("precedence", number)}
        for number, p in enumerate(attached, start=1)
    ]
    last = max((link["precedence"] for link in links), default=0)
    links.append({"id": policy_id, "precedence": last + 1})
    body = {k: v for k, v in app.items() if k not in _APP_SERVER_FIELDS} | {"policies": links}
    print(f"previous application: {json.dumps(_masked(app))}")
    stop = _shared.write_gate(args, f"attach policy {args.policy!r} to application {args.name!r}")
    if stop is not None:
        return stop
    api_result(api_put(token, _url(args, "apps", app["id"]), body), "application update")
    print(f"policy {args.policy!r} attached to {args.name!r}")
    return _shared.EXIT_OK


def _delete(token: str, args: argparse.Namespace, kind: str, item: dict[str, Any]) -> int:
    label = "application" if kind == "apps" else "policy"
    print(f"previous {label}: {json.dumps(_masked(item))}")
    used = f" used by {item['app_count']} application(s)" if item.get("app_count") else ""
    stop = _shared.write_gate(args, f"delete {label} {args.name!r} ({item['id']}){used}")
    if stop is not None:
        return stop
    api_result(api_delete(token, _url(args, kind, item["id"])), f"{label} delete")
    print(f"deleted {label} {args.name!r}")
    return _shared.EXIT_OK


def _cmd_app_delete(token: str, args: argparse.Namespace) -> int:
    return _delete(token, args, "apps", _require(token, args, "apps", args.name))


def _cmd_policy_delete(token: str, args: argparse.Namespace) -> int:
    return _delete(token, args, "policies", _require(token, args, "policies", args.name))


def _cmd_policy_list(token: str, args: argparse.Namespace) -> int:
    for policy in api_list(token, _url(args, "policies")):
        if args.json:
            print(json.dumps(policy))
        else:
            fields = (policy.get(k) for k in ("id", "decision", "app_count", "name"))
            print("\t".join(str(f) for f in fields))
    return _shared.EXIT_OK


def _rules(args: argparse.Namespace) -> dict[str, Any]:
    """The rule lists given on the command line and in `--rules-file`."""
    sets: dict[str, list[Any]] = {}
    if args.rules_file:
        data: Any = json.loads(Path(args.rules_file).read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not all(
            key in _RULE_SETS and isinstance(value, list)
            for key, value in data.items()  # pyright: ignore[reportUnknownVariableType]
        ):
            raise ValueError("--rules-file holds include/require/exclude lists and nothing else")
        sets = dict(data)  # pyright: ignore[reportUnknownArgumentType]
    emails: list[str] = args.include_email or []
    for email in emails:
        sets.setdefault("include", []).append({"email": {"email": email}})
    providers: list[str] = args.require_login_method or []
    for provider in providers:
        sets.setdefault("require", []).append({"login_method": {"id": provider}})
    return sets


def _cmd_policy_create(token: str, args: argparse.Namespace) -> int:
    body: dict[str, Any] = {"name": args.name, "decision": args.decision, **_rules(args)}
    if not body.get("include"):
        raise ValueError("a policy needs at least one include rule")
    if _shared.one_named(api_list(token, _url(args, "policies")), args.name, "policy") is not None:
        raise RuntimeError(f"a policy named {args.name!r} already exists; nothing written")
    stop = _shared.write_gate(args, f"create policy: {json.dumps(body)}")
    if stop is not None:
        return stop
    print(api_result(api_post(token, _url(args, "policies"), body), "policy create")["id"])
    return _shared.EXIT_OK


def _cmd_policy_update(token: str, args: argparse.Namespace) -> int:
    changes = _rules(args)
    if args.decision:
        changes["decision"] = args.decision
    if not changes:
        print("ERROR: give --decision or a rule to change", file=sys.stderr)
        return _shared.EXIT_USAGE_ERROR
    current = _get(token, args, "policies", args.name)
    unknown = sorted(current.keys() - {*_POLICY_FIELDS, *_POLICY_SERVER_FIELDS})
    if unknown:
        raise RuntimeError(
            f"policy {args.name!r} has settings this update would drop: {', '.join(unknown)}; "
            "nothing written"
        )
    body = {k: current[k] for k in _POLICY_FIELDS if current.get(k) is not None} | changes
    if not body.get("include"):
        raise ValueError("a policy needs at least one include rule")
    print(f"previous policy: {json.dumps(current)}")
    stop = _shared.write_gate(args, f"update policy {args.name!r} to: {json.dumps(body)}")
    if stop is not None:
        return stop
    path = _url(args, "policies", current["id"])
    api_result(api_put(token, path, body), "policy update")
    print(f"updated policy {args.name!r}")
    return _shared.EXIT_OK
