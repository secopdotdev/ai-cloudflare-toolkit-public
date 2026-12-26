# Non-interactive auth quickstart

For CI jobs, cron and agents: nothing here prompts. For setting up a workstation by hand, see the
README's Install section instead.

## 1. Install

From a checkout of this repository:

```bash
pip install .
```

## 2. Supply the token

Use a scoped API token. Pick one source.

**Process environment (Linux, macOS; the usual CI case).** Have the runner inject
`CLOUDFLARE_API_TOKEN` from its secret store. No other step: `cft` reads it. On Windows add
`--store process-env`, because the default there is the DPAPI store.

**Pipe per command.** When a secret manager prints the value on stdout:

```bash
printf %s "$CLOUDFLARE_API_TOKEN" | cft token verify --token-stdin
```

**`.env` file (host that keeps it between runs).** Write it once, then name it on every command.
The file holds the token in cleartext: keep it out of git and mode 0600.

```bash
printf %s "$CLOUDFLARE_API_TOKEN" | cft token store --token-stdin --zone-id "$CLOUDFLARE_ZONE_ID" --env-path .env
cft token verify --env-path .env
```

## 3. Check before the real job

```bash
cft token preflight
cft token verify
```

`preflight` is offline and prints no values. `verify` exits 0 when the token works, 1 when
Cloudflare rejects it, reports a status other than `active`, or cannot be reached, and 2 when no
usable token was found. Stop on any non-zero code.
An account-owned (`cfat_`) token needs `cft token verify --account-id <id>`.

## 4. Writes without a terminal

Preview with `--dry-run`, have a person approve, then run the write with the gate that
`cft <noun> <verb> --help` shows (`--yes`, or `--plan-sha256` with the digest from the matching
`plan`).

Some writes have no gate: running the command writes. They are `token store` and
`firewall ingest` (a local log and cursor), so get the approval before running one. Both take
`--dry-run`.
`certmanager preflight --write-probe` and `ip freshness --update` write as soon as that flag is
given.
