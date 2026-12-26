"""broker.py — CLI entry point for storing/verifying Cloudflare API credentials."""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from typing import Any

from cloudflare_toolkit._token_input import add_token_args, resolve_token
from cloudflare_toolkit.cli._shared import (
    SafeArgumentParser,
    add_account_id_arg,
    build_read_store,
    usable_token,
)
from cloudflare_toolkit.cred_store import (
    NOT_PERSISTENT_MESSAGE,
    CredBroker,
    CredStore,
    ProcessEnvStore,
    keyring_hint,
)
from cloudflare_toolkit.token_policy import not_before_problem

_SERVICE_NAME = "cloudflare"
_CF_VERIFY_URL = "https://api.cloudflare.com/client/v4/user/tokens/verify"


def _http_get(url: str, token: str) -> dict[str, Any]:
    req = urllib.request.Request(  # noqa: S310  # URL is the hardcoded CF verify endpoint
        url,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310
            return json.loads(resp.read().decode())  # type: ignore[no-any-return]
    except urllib.error.HTTPError as exc:
        try:
            body: dict[str, Any] = json.loads(exc.read().decode())
        except Exception:
            body = {}
        return {"success": False, "errors": body.get("errors", [str(exc)])}


def _store_credentials(store: CredStore, token: str, zone_id: str) -> None:
    store.store("CLOUDFLARE_API_TOKEN", token)
    store.store("CLOUDFLARE_ZONE_ID", zone_id)
    print("  CLOUDFLARE_API_TOKEN and CLOUDFLARE_ZONE_ID stored in credential store")


def _verify_token(token: str, account_id: str | None = None) -> bool:
    url = _CF_VERIFY_URL
    if account_id:
        url = url.replace("/user/", f"/accounts/{account_id}/")
    result = _http_get(url, token)
    if result.get("success"):
        result_obj: dict[str, Any] = result.get("result") or {}
        status: str = result_obj.get("status", "unknown")
        if status != "active":
            print(f"  CF token verification: FAILED (status={status})", file=sys.stderr)
            return False
        if problem := not_before_problem(result_obj.get("not_before")):
            print(f"  CF token verification: FAILED ({problem})", file=sys.stderr)
            return False
        print(f"  CF token verification: OK (status={status})")
        return True
    errors: list[object] = result.get("errors", [])
    print(f"  CF token verification: FAILED — {errors}", file=sys.stderr)
    return False


def _build_parser() -> argparse.ArgumentParser:
    p = SafeArgumentParser(
        prog="python -m cloudflare_toolkit.broker",
        description="Store and verify Cloudflare API credentials.",
    )
    CredBroker.add_store_args(p)
    add_token_args(
        p,
        purpose="CLOUDFLARE_API_TOKEN to store",
        default_note="none; --verify then checks the stored one",
    )
    p.add_argument("--zone-id", default=None, metavar="ZONE_ID",
                   help="CLOUDFLARE_ZONE_ID value to store.")
    p.add_argument("--verify", action="store_true",
                   help="Verify the stored/provided token against the Cloudflare API.")
    add_account_id_arg(p, required=False)
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    dry_run: bool = args.dry_run

    try:
        # Warns on the argv path rather than blocking: --token is the only way to
        # seed an empty store, so removing it would leave no bootstrap path at all.
        args.token = resolve_token(args)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    store: CredStore | None = None
    # A dry run that would store builds the store too, so it refuses what a real run refuses,
    # and one that would verify reads the token it would have used.
    if not dry_run or args.token or args.zone_id or args.verify:
        try:
            store = build_read_store(args, _SERVICE_NAME)
        except (ValueError, RuntimeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

    if args.token or args.zone_id:
        if not args.token or not args.zone_id:
            print("ERROR: --token and --zone-id must both be provided together.", file=sys.stderr)
            return 1
        # Both are checked before either is written.
        if (
            usable_token("CLOUDFLARE_API_TOKEN", args.token) is None
            or usable_token("--zone-id", args.zone_id) is None
        ):
            return 1
        if isinstance(store, ProcessEnvStore):
            print(f"ERROR: {NOT_PERSISTENT_MESSAGE}", file=sys.stderr)
            return 1
        if dry_run:
            print("  [dry-run] would store CLOUDFLARE_API_TOKEN and CLOUDFLARE_ZONE_ID")
        else:
            assert store is not None  # noqa: S101
            try:
                _store_credentials(store, args.token, args.zone_id)
            except (ValueError, RuntimeError) as exc:  # RuntimeError: the backend refused
                print(f"ERROR: could not store the credentials: {exc}", file=sys.stderr)
                return 1

    if args.verify:
        token = args.token
        if token is None and store is not None:
            try:
                token = store.retrieve("CLOUDFLARE_API_TOKEN")
            except (ValueError, RuntimeError) as exc:  # RuntimeError: the backend refused
                print(f"ERROR: could not read the credential store: {exc}", file=sys.stderr)
                return 1
        if token is None:
            if hint := keyring_hint(args.store, args.env_path):
                print(hint, file=sys.stderr)
            print("ERROR: No token available — provide --token or store credentials first.",
                  file=sys.stderr)
            return 1
        if usable_token("CLOUDFLARE_API_TOKEN", token) is None:
            return 1
        if dry_run:
            print("  [dry-run] would verify CLOUDFLARE_API_TOKEN against Cloudflare API")
        else:
            if not _verify_token(token, args.account_id):
                return 1

    if not args.token and not args.verify:
        print("Nothing to do — provide --token/--zone-id to store, --verify to check.",
              file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
