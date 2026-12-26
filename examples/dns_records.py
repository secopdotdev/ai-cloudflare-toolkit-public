"""List a zone's records; show, or with --yes create, one CNAME."""
from __future__ import annotations

import _common

from cloudflare_toolkit.dns import CloudflareClient


def main() -> None:
    p = _common.parser(__doc__ or "")
    p.add_argument("--yes", action="store_true", help="Really create the record.")
    args = _common.parse(p)
    client = CloudflareClient(_common.read_token(args.env_path))

    zone_id = client.find_zone_id(args.fqdn)
    for name, types in client.get_dns_records(zone_id, args.fqdn).items():
        print(f"{name}  {', '.join(types)}")

    name, target = f"new.{args.fqdn}", args.fqdn
    if args.yes:
        client.create_cname(zone_id, name, target)
        print(f"created CNAME {name} -> {target}")
    else:
        print(f"would create CNAME {name} -> {target} (pass --yes to do it)")


if __name__ == "__main__":
    main()
