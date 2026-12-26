"""Show a zone's HSTS and origin-pull settings, and what applying HSTS would change."""
from __future__ import annotations

import _common

from cloudflare_toolkit.hsts import apply_hsts, read_hsts
from cloudflare_toolkit.origin_tls import get_aop_enabled, list_client_certs


def main() -> None:
    args = _common.parse(_common.parser(__doc__ or ""))
    token = _common.read_token(args.env_path)

    zone_id, policy = read_hsts(token, args.fqdn)
    print(f"HSTS now: {policy}")
    apply_hsts(token, args.fqdn, dry_run=True)

    print(f"origin pull enabled: {get_aop_enabled(token, zone_id)}")
    print(f"origin-pull certificates: {len(list_client_certs(token, zone_id))}")


if __name__ == "__main__":
    main()
