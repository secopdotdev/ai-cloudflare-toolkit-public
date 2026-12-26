#!/usr/bin/env sh
# Firewall events: a digest of the last 6 hours, then an incremental ingest into ./firewall-out.
# Usage: sh examples/firewall.sh [DOMAIN]   offline: CFT="python examples/fake_cft.py"
set -eu
CFT="${CFT:-cft}"
case "${1:-}" in -h|--help) sed -n '2,3p' "$0"; exit 0 ;; esac
DOMAIN="${1:-example.com}"
OUT="${OUT:-firewall-out}"

$CFT firewall digest --fqdn "$DOMAIN" --hours 6 --top 5
$CFT firewall ingest --fqdn "$DOMAIN" --log-path "$OUT/events.log" --state-path "$OUT/state.json"
