"""Arguments and credential lookup shared by the Python recipes."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import fake_cloudflare

from cloudflare_toolkit import cred_store
from cloudflare_toolkit.cred_store import value_problem


def parser(description: str) -> argparse.ArgumentParser:
    """A parser with the options every recipe takes. No option accepts a token."""
    p = argparse.ArgumentParser(description=description)
    p.add_argument("--fqdn", default=fake_cloudflare.ZONE, help="Domain (default: %(default)s).")
    p.add_argument("--env-path", type=Path, help="Read credentials from this .env file.")
    p.add_argument("--fake", action="store_true", help="Run offline against a canned API.")
    return p


def parse(p: argparse.ArgumentParser) -> argparse.Namespace:
    """Parse the command line and, with `--fake`, install the fake API."""
    args = p.parse_args()
    if args.fake:
        fake_cloudflare.install()
    return args


def read_token(env_path: Path | None) -> str:
    """The stored token. Exits 2 without one; the value is never printed."""
    # Looked up on the module: `--fake` replaces it.
    token = cred_store.auto_select_store("cloudflare", env_path).retrieve("CLOUDFLARE_API_TOKEN")
    problem = value_problem("CLOUDFLARE_API_TOKEN", token) if token else "no token is stored"
    if not token or problem:
        print(f"ERROR: {problem}; see docs/automation-quickstart.md", file=sys.stderr)
        sys.exit(2)
    return token
