#!/usr/bin/env sh
# DNS records: list, then preview a create, an update and a delete. Nothing is written.
# Usage: sh examples/dns.sh [DOMAIN] [RECORD]   offline: CFT="python examples/fake_cft.py"
# RECORD is an existing CNAME to preview changing (default: app.DOMAIN).
set -eu
CFT="${CFT:-cft}"
case "${1:-}" in -h|--help) sed -n '2,4p' "$0"; exit 0 ;; esac
DOMAIN="${1:-example.com}"
RECORD="${2:-app.$DOMAIN}"

$CFT dns list --fqdn "$DOMAIN"
$CFT dns create --fqdn "new.$DOMAIN" --target "$DOMAIN" --dry-run
$CFT dns update --fqdn "$RECORD" --target "lb.$DOMAIN" --dry-run
$CFT dns delete --fqdn "$RECORD" --dry-run
