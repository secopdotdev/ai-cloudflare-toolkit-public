# Authenticated Origin Pulls (AOP)

How the toolkit provisions AOP, the credential model and the required token permissions. `cft tls`
needs the `openssl` program to read certificate names.

## What exists

| Unit | Role |
|---|---|
| `src/cloudflare_toolkit/origin_tls.py` | `ensure_origin_pull` (idempotent: upload, enable + verify, then delete stale certs of ours), zone and per-hostname cert/association helpers, and the per-hostname `build_plan` / `plan_digest` / `apply_plan` / `run_plan_apply` / `run_hostname_status`. |
| `cft tls` | `status` (zone-level, or per-hostname with `--hostname`), `provision`, `plan`, `apply`, `disable`, over the same `origin_tls` functions. |
| `src/cloudflare_toolkit/_http.py` → `api_put` | The PUT helper AOP's settings endpoint needs (twin of `api_patch`). |
| `cft token audit` → `REQUIRED_SCOPES["aop"]` | The required permission set: `["Zone Read", "SSL and Certificates Write"]`. |

**API contract** (`api.cloudflare.com/client/v4`):

```
GET  /zones/{zone_id}/origin_tls_client_auth            -> list certs
POST /zones/{zone_id}/origin_tls_client_auth            -> upload {certificate, private_key}
PUT  /zones/{zone_id}/origin_tls_client_auth/settings   -> {enabled: bool}
DELETE /zones/{zone_id}/origin_tls_client_auth/{id}     -> delete a stale zone cert
GET/POST /zones/{zone_id}/origin_tls_client_auth/hostnames/certificates   -> per-hostname certs
GET/PUT  /zones/{zone_id}/origin_tls_client_auth/hostnames[/{host}]       -> associations
DELETE   /zones/{zone_id}/origin_tls_client_auth/hostnames/certificates/{id}
```

**Stale-cert cleanup.** `ensure_origin_pull` uploads the target if absent, enables AOP and
re-reads it, and only then deletes other certs whose subject CN is `<fqdn> origin pull`
(ours); any other cert is reported in `foreign` and left alone. Give your certificate that CN
(see the `openssl req` example in the [README](../README.md)); `provision`, `plan` and `apply` warn
when it has another one. A certificate list that spans more than one page is refused, as only the
first page is read.

**Old certs stay until the new one is live.** A deletion needs Cloudflare to report the new
cert `active`: `status` of the zone cert, and `cert_status` (and `status`) of every listed
hostname. `initializing`, `pending_deployment`, any other value or a missing field keeps the
old certs (`kept_stale` / `kept_pending_activation`), as does running without `--enable`.
Nothing polls: run again (`apply`: plan and approve again) once the new cert is active.
Statuses are those in Cloudflare's API reference for Authenticated Origin Pulls
(developers.cloudflare.com/api). A cert of ours in `pending_deletion` or `deleted` is neither
reused nor deleted again. If Cloudflare refuses a delete with error 1433 (a code not found in
Cloudflare's docs), the run keeps that cert, says so on stderr and succeeds (`kept_stale` /
`kept_refused`).

**Per-hostname plan/apply.** `cft tls plan` is GET-only and prints the plan plus its SHA-256
digest. `cft tls apply` re-plans and writes only when the digest equals the approved one
(`--plan-sha256`, or the env key `CLOUDFLARE_AOP_APPROVED_PLAN`, inline `# comment` tolerated,
cleared after one apply). Order: upload, associate, verify by GET, then delete stale
unreferenced certs of ours. Hostnames held by a foreign cert are a conflict and apply refuses.
**Apply also refuses (exit 1, zero writes) while the plan's `foreign` list is non-empty**
(`apply_blocked` in the plan names why): the per-hostname association PUT may replace the zone's
whole association list, and this tool only reads the associations of the hostnames you pass, so
it cannot preserve other hosts' associations. A foreign hostname cert is the only way another
host can hold an association, hence the refusal. What IS protected: foreign certs are never
deleted.

**Apply refuses unless `CLOUDFLARE_AOP_ALLOW_FOREIGN_CERTS=true`** (default false). This is a
safety-weakening key, so it is read strictly (the rule is pinned by
`tests/aop_override_cases.json`): enabled ONLY when the key appears exactly once in the env file
and/or the process environment and every present source says exactly `true` (case-insensitive;
one matching quote pair and an inline `  # comment` are stripped; one leading BOM and CRLF line
ends are tolerated). NOT enabled, with a note on stderr naming the reason (never silent): a
duplicate key (`CLOUDFLARE_AOP_ALLOW_FOREIGN_CERTS appears more than once; override NOT
enabled`), a padded value (` true`, `true `), `$`/`${...}` expansion, `K = true`, an indented or
`export` line, malformed quoting, a bare CR/VT/FF/NEL/U+2028/9 line separator anywhere in the
file, an undecodable file, or any disagreement between process environment and env file (an
empty/unset process value counts as absent; a non-`true` process value never masks a file
`true`, it disables the override). With it enabled, `apply_blocked` is null and the refusal
becomes a recorded decision: the plan's `zone_wide_impact` line names the foreign cert ids and
CNs, `foreign_override: true` is added and bound into the approval digest (flipping the key
invalidates a prior approval; default-off plans are byte-identical to before). No foreign cert
is ever deleted or modified under the override either; only the association PUT's reach is
accepted. The refusal message itself also carries the ids and CNs. Cert rows in the plan are
sorted by id (API order cannot stale an approval). Exit codes: 0 ok, 1 failure, 2 usage/no
token, 3 plan not approved (nothing written). `cft tls status --hostname ... --expected-zone ...`
reports `hostnames_enabled`.

## Intention

Zone-level AOP makes Cloudflare's edge present **our** client certificate to the origin, which
is configured to verify it, defeating the orange-cloud bypass with **zero** end-user device
impact. The tooling takes a `--fqdn` (apex auto-resolved), cert/key files and a token; it
hard-codes nothing about any one deployment.

## Credential model: fall-through

The token resolves by **fall-through**, so both a least-privilege split and a single monolithic
key work:

1. a **dedicated** least-privilege SSL:Edit token (`CLOUDFLARE_ORIGIN_TLS_RW_TOKEN`), then
2. its second accepted name (`CF_ORIGIN_TLS_RW_TOKEN`), then
3. the **monolithic** all-scopes token (`CLOUDFLARE_API_TOKEN`).

`--token` and `--token-stdin` override the lookup.

## Required token permissions

| Permission group | Level | Why |
|---|---|---|
| `SSL and Certificates` · **Edit** | **Zone** | upload the origin-pull cert + toggle AOP |
| `Zone` · **Read** | Zone | resolve the zone id from the apex |

**"Account-based" token = resource scope, not a permission.** There is **no** account-level
AOP permission. `SSL and Certificates · Edit` is a **Zone permission group**; an
"account-based" token simply sets its **Resources** to *All zones from an account* rather
than a single zone.

## Token kind: user-owned vs account-owned

Cloudflare issues two **kinds** of API token. `cft tls` sends a bearer token to zone-scoped
endpoints and never introspects it, so either kind works unchanged.

| Kind | Created at | Best for |
|---|---|---|
| **Account-owned** *(recommended)*, secret prefixed `cfat_` | Manage Account → Account API Tokens (Superadmin only) | Unattended service credentials, decoupled from any individual; survives offboarding |
| **User-owned** | My Profile → API Tokens | A credential tied to a specific user login |

**Recommendation:** a **dedicated, account-owned token scoped to the single target zone**,
carrying only `Zone:Read` + `SSL and Certificates:Edit`, placed in the dedicated credential key
(`CLOUDFLARE_ORIGIN_TLS_RW_TOKEN`). This is least-privilege on both the *scope* axis
(dedicated, single-zone) and the *ownership* axis (service-owned, not person-owned).

An account-owned token has **no user context**: verify or audit it with `--account-id`.

## Verifying scope (capability probe, not self-audit)

`cft token audit` reads a token's own policies, which requires **`API Tokens Read`** (user token)
or **`Account API Tokens Read`** (account-owned token) on the token itself. An AOP-only token
(Zone Read + SSL:Edit) **does not** carry that permission and **should not** (least privilege), so
the audit says it cannot audit the token and exits 2.

The check for an AOP token is therefore a **capability probe**:

```
cft tls status --fqdn app.example.com     # HTTP 200 + JSON => SSL read works
```

A `200` from `GET /zones/{id}/origin_tls_client_auth` proves the SSL-read half; a successful
`cft tls provision --fqdn app.example.com --cert-file client.pem --key-file client.key --enable
--yes` proves the SSL-write half. That command writes to the zone.
