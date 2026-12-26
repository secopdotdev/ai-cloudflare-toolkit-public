"""Append new firewall events to a log file, resuming from the saved cursor."""
from __future__ import annotations

from pathlib import Path

import _common

from cloudflare_toolkit.firewall import fetch_events


def main() -> None:
    p = _common.parser(__doc__ or "")
    p.add_argument(
        "--out", type=Path, default=Path("firewall-out"),
        help="Directory for events.log and state.json (default: %(default)s).",
    )
    args = _common.parse(p)
    token = _common.read_token(args.env_path)

    count = fetch_events(token, args.fqdn, args.out / "events.log", args.out / "state.json")
    print(f"{count} new events in {args.out / 'events.log'}")


if __name__ == "__main__":
    main()
