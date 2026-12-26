#!/usr/bin/env sh
# HSTS and origin TLS: read the current state and preview changes. Nothing is written.
# Usage: sh examples/hsts_tls.sh [DOMAIN]   offline: CFT="python examples/fake_cft.py"
set -eu
CFT="${CFT:-cft}"
case "${1:-}" in -h|--help) sed -n '2,3p' "$0"; exit 0 ;; esac
DOMAIN="${1:-example.com}"

$CFT hsts apply --fqdn "$DOMAIN" --dry-run
$CFT hsts disable --fqdn "$DOMAIN" --dry-run
$CFT tls status --fqdn "$DOMAIN"
$CFT tls disable --fqdn "$DOMAIN" --dry-run
