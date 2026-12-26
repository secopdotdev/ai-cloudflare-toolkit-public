"""Report which credentials the store can resolve, without showing any value."""
from __future__ import annotations

import _common

from cloudflare_toolkit import cred_store


def main() -> None:
    args = _common.parse(_common.parser(__doc__ or ""))
    store = cred_store.auto_select_store("cloudflare", args.env_path)
    print(f"backend: {type(store).__name__}")
    for key in ("CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ZONE_ID"):
        print(f"{key}: {'set' if store.exists(key) else 'not set'}")


if __name__ == "__main__":
    main()
