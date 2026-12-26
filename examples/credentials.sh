#!/usr/bin/env sh
# Credential resolution: check the backends, verify the token, preview storing it in a .env file.
# Usage: sh examples/credentials.sh [ZONE_ID]   offline: CFT="python examples/fake_cft.py"
# The token is read from CLOUDFLARE_API_TOKEN or the store and only ever piped.
set -eu
CFT="${CFT:-cft}"
case "${1:-}" in -h|--help) sed -n '2,4p' "$0"; exit 0 ;; esac
ZONE_ID="${1:-zone0example}"

$CFT token preflight
$CFT token verify
if [ -n "${CLOUDFLARE_API_TOKEN:-}" ]; then
    printf %s "$CLOUDFLARE_API_TOKEN" |
        $CFT token store --token-stdin --zone-id "$ZONE_ID" --env-path .env --dry-run
fi
