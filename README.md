# agent-locksmith

A Rust credential proxy that sits between AI agents and external services.
Agents never see provider API keys — locksmith injects credentials, enforces
per-agent ACLs, audits every request, and routes outbound traffic through a
configurable egress chain.

Start with the [documentation index](docs/README.md): the operator guide,
agent integration, reference pages and change notes. Locksmith runs as a
native daemon, standalone or in Incus containers (see [Deployment](#deployment)).

See [Cargo.toml](Cargo.toml) for the crate version and
[explicit account binding notes](docs/changes/explicit-account-bindings.md)
for the 3.0.0 explicit-account compatibility change.

## What it does

- **Agent sends:** `POST /api/anthropic/v1/messages` with the agent's per-agent
  bearer token (no provider API key).
- **Locksmith validates:** the bearer is registered + the agent's ACL allows
  `anthropic` and its explicit account binding is available.
- **Locksmith forwards:** `POST https://api.anthropic.com/v1/messages` with
  `x-api-key: <real provider key>` injected from sealed-at-rest creds.
- **Locksmith audits:** one row per request — agent identity, tool, status,
  latency, auth_mode.

The agent discovers available tools via `GET /tools` (kind=tool) and
`GET /models` (kind=model). Discovery is per-agent ACL-filtered. Internal
middleware (`kind=infra`) is operator-only.

## Highlights (v3.0.0)

- **Offline integration authoring** — strict immutable definitions and disabled
  native instances pinned to exact revisions, with matching operator API/CLI.
  No provider verification, credential, account selection or grant is implied.
  See [authoring setup](docs/operator/integration-definitions.md).
- **Native MCP sessions and reviewed tools** — authenticated stateful2025-11-25
  sessions with finite current per-agent contracts, explicit None/sealed-bearer
  accounts and committed admission before one useful call. See [operator setup](docs/operator/native-mcp.md),
  [review/grants](docs/operator/native-tool-review.md) and the
  [agent interface](docs/agents/native-mcp.md). Stale observations
  require deliberate refresh; unknown outcomes never cause automatic replay.

- **Kind-discriminated registrations (Phase E)** — `model` / `tool` / `infra`
  taxonomy. Agents reason about LLMs vs service tools differently;
  operator-only middleware lives in its own kind.
- **Per-agent bearer + ACL** — each agent registration carries an
  `allowlist` / `denylist`. The proxy hot path enforces it before reaching
  upstream.
- **mTLS feature flag** — listener `auth_mode: bearer | mtls | both`.
  Admin HTTPS path gets the same treatment.
- **OAuth credential variant (Phase F)** — `AuthSpec::OauthPkce` and
  `AuthSpec::OauthDeviceCode` for codex / copilot / anthropic-oauth /
  google-gemini-cli / qwen-cli. Refresh tokens sealed at rest with
  AES-GCM (`LOCKSMITH_OAUTH_SEALING_KEY`); access tokens auto-refresh.
- **Explicit account bindings (D1)** — each authenticated agent must select an
  account for each permitted registration. Agents can intentionally share X or
  select distinct Y. Missing bindings deny with 403; unavailable selected sources
  fail with 503. Clearing denies the next request; catalog templates never supply
  fallback authority. OAuth labels require consistent explicit metadata.
  See [upgrade and change notes](docs/changes/explicit-account-bindings.md).
- **codex `ChatGPT-Account-ID` injection (Phase G2)** — locksmith
  decodes the access-token JWT at OAuth bootstrap/refresh, extracts
  `chatgpt_account_id`, and injects the required
  `ChatGPT-Account-ID` header on `/backend-api/codex/*` upstream
  calls. Agents proxied through locksmith get full ChatGPT plan auth
  (Responses API) without needing to be JWT-aware OAuth clients
  themselves. See [`docs/concepts/oauth-flow.md`](docs/concepts/oauth-flow.md).
- **codex Responses API body fixup (Phase G3)** — on requests where
  the upstream is codex AND the path is `/responses`, locksmith
  inspects the JSON body and injects/overrides the three codex-
  required fields: `store: false`, `stream: true`, `instructions:
  <default>` (preserves user-supplied `instructions`). Agents that
  send a generic `openai-responses` body shape get a working codex
  call without needing codex-specific code paths, for bodies up to the
  route's body limit.
  Audit captures `details.codex_body_fixup` when fixup happened.
- **codex required-header injection (Phase G4)** — locksmith
  injects `OpenAI-Beta: responses=experimental` (forced) and
  `originator: <agent-name>` (preserves agent-supplied value
  otherwise) on every `/backend-api/codex/*` upstream call. Combined
  with G2 (ChatGPT-Account-ID) and G3 (body fields), agents can call
  codex with only `Authorization: Bearer lk_…` + minimal body —
  locksmith owns every codex-specific wire piece.
- **Seed catalog** — 15 default providers baked into the image
  (anthropic, openai, openrouter, ai-gateway, ollama, lmstudio, tavily,
  github, duckduckgo, wikipedia + 5 OAuth providers). Operators
  provide `.env` credentials and override site-specific fields via the
  admin API.
- **Admin substrate** — UDS (default) and optional HTTPS for cross-host
  operations. Agent registration, tool/model PUT, audit query, OAuth
  bootstrap, per-agent credential overrides.
- **Audit** — every proxy request + admin write emits one structured
  audit row; SQLite + optional JSONL mirror. Phase G adds
  `agent_name` (LEFT JOIN), `auth_source` (registration vs override),
  and `oauth_session_label` to every `proxy_request` row.
- **Memory-safe secrets** — credentials in `secrecy::SecretString`
  (zeroized on drop); never logged, never in HTTP responses.
- **Upstream CA trust (v2.7.0)** — optional `tls.upstream_ca_bundle`
  adds a private/internal CA to the client root store so locksmith can
  verify HTTPS upstreams behind an internal CA (e.g. a self-hosted inference
  platform). Adds roots only; verification is never disabled.
- **Per-route upstream CA** — a registration can carry its own PEM trust
  anchors (`--upstream-ca-file`). That route trusts only them, an
  intermediate alone is enough, and no other route is affected.
- **Query-string forwarding (v2.7.1)** — the proxy now re-attaches the
  inbound query string to the upstream URL. Query-driven GETs (e.g.
  ComfyUI `/view?filename=...`, paginated/filtered REST APIs) previously
  reached the upstream stripped and 404'd.
- **Credential custody backends (Phase J, v2.8.0)** — besides env vars,
  a registration or per-agent override can hold its credential as
  `stored_*` (locksmith seals the value at rest under
  `LOCKSMITH_CREDENTIAL_SEALING_KEY`; write-once, reveal-never — no
  1Password needed) or `op_*` (an `op://` reference resolved by the
  1Password CLI at startup and on change, never per request). An
  unresolvable credential fails the request loudly (503) instead of
  forwarding it stripped.
- **Operational-log stream (Phase J, v2.8.0)** — secret-free operational
  events in their own table with independent retention, queried via
  `GET /admin/operator/logs?level=&component=&since_ms=&until_ms=&limit=&offset=`.
  `level` is one of `info`, `warn`, `error` (exact match, not a minimum);
  `component` is one of `oauth`, `registry`, `agent`, `proxy`, `config`.
  Other values return 400 `invalid_level` / `invalid_component`.
  `until_ms` is exclusive; `limit` defaults to 100.

## Two-binary layout

```
locksmithd   the daemon (src/main.rs)
locksmith    operator + agent self-service CLI (src/cli/main.rs)
```

CLI subcommands: `agent` (operator), `tool` / `model` / `infra` (operator —
catalog management), `oauth` (operator — OAuth session bootstrap), `audit`,
`bootstrap` (token mint), `mtls`, `status` / `rotate` (agent self-service).

## Quick start

### Build

```bash
cargo +1.94.0 build --locked --release --bins
# binaries: target/release/{locksmith,locksmithd}
```

Rust 1.94.0 is the tested compiler, not a minimum-version promise. Optimized
builds are validated locally on macOS ARM64; other platforms remain unproved. See the
[build recipe and identity checks](docs/development/build-identity.md#build-with-the-tested-recipe)
for prerequisites, explicit-target paths and evidence limits.

### Configure

```yaml
# /etc/locksmith/config.yaml
listen:
  host: "127.0.0.1"
  port: 9200
  auth_mode: bearer       # bearer | mtls | both
  admin_socket:
    path: "/var/run/locksmith/admin.sock"

operator_credentials_path: "/etc/locksmith/operators.yaml"

database:
  path: "/var/lib/locksmith/locksmith.db"

audit:
  retention_days: 90
  sweep_interval_seconds: 3600

# Required unless egress.mode is external: every seeded route is proxied.
egress_proxy: "http://127.0.0.1:8888"
```

The seed catalog at `/etc/locksmith/seed/catalog.yaml` (install it from
`seed/catalog.yaml`) populates the registrations table on first boot. Operators
provide credentials via env vars, sealed `stored_*` values or `op://`
references; no per-tool YAML required for the 15 default providers.

### Run (standalone)

Follow [getting started](docs/development/getting-started.md) for a private config,
operator bootstrap, real agent registration and explicit selection. An ACL alone
no longer enables calls. Run the repeatable local cutover smoke:

```sh
cargo build --bins
cargo test --test explicit_binding_smoke_test -- --nocapture
```

It starts disposable actual daemon/CLI processes and verifies receiving accounts,
denials, reviewed migration, restart and cleanup. Existing installations need the
[offline migration procedure](docs/concepts/migrating-account-bindings.md).
Live providers and installed deployments are separate verification.

### Run (production)

Run `locksmithd` as a native systemd service from the hardened template in
`dist/systemd/`, or in Incus system containers rendered by `dist/edge/` (see
[edge packaging](docs/operator/edge-packaging.md)). Choose an egress
mode for proxied routes; see [Deployment](#deployment).

## Wire surface

### Public (per-agent-bearer authenticated; ACL-filtered)

```
GET  /livez                      unauthenticated; liveness probe
GET  /readyz                     unauthenticated; readiness (503 if any
                                 tool with auth has no resolved credential)
GET  /version                    unauthenticated
GET  /skill                      auth-optional; markdown personalised when
                                 a valid agent bearer is supplied
GET  /tools                      kind=tool catalog, ACL-filtered
GET  /models                     kind=model catalog, ACL-filtered
ANY  /api/{tool_name}/{*path}    proxy hot path
```

### Operator (operator-credential authenticated; UDS or HTTPS)

```
GET    /admin/operator/agents
POST   /admin/operator/agents                    register an agent
GET    /admin/operator/agents/{public_id}
PATCH  /admin/operator/agents/{public_id}        modify ACL
POST   /admin/operator/agents/{public_id}/revoke

GET    /admin/operator/{tools,models,infra}
GET    /admin/operator/{tools,models,infra}/{name}
PUT    /admin/operator/{tools,models,infra}/{name}
DELETE /admin/operator/{tools,models,infra}/{name}
POST   /admin/operator/{tools,models,infra}/{name}/enable
PUT    /admin/operator/{tools,models,infra}/{name}/credential   seal a stored value (Phase J)
DELETE /admin/operator/{tools,models,infra}/{name}/credential   clear it

GET    /admin/operator/agents/{public_id}/credentials           per-agent overrides (Phase G)
PUT    /admin/operator/agents/{public_id}/credentials/{reg}     set an override AuthSpec
DELETE /admin/operator/agents/{public_id}/credentials/{reg}     clear it
PUT    /admin/operator/agents/{public_id}/credentials/{reg}/credential   stored override value (Phase J)

POST   /admin/operator/oauth/{name}/bootstrap    OAuth session (Phase F)
GET    /admin/operator/oauth/{name}              session status
DELETE /admin/operator/oauth/{name}              revoke

GET    /admin/operator/bootstrap_tokens
POST   /admin/operator/bootstrap_tokens
POST   /admin/operator/bootstrap_tokens/{public_id}/revoke

GET    /admin/operator/audit                     audit query
GET    /admin/operator/logs                      operational-log query (Phase J)
```

### Error envelope (§4.7.9)

Every error locksmith generates (agent listener and admin API) renders as
the envelope below. Upstream error bodies pass through unchanged, and native
MCP errors have their own shape.

```json
{ "error": { "type": "...", "code": "...", "message": "..." } }
```

Codes include `reserved_name`, `auth_required`,
`wrong_kind`, `model_auth_required`, `tool_not_allowed`,
`invalid_credential`, `oauth_session_missing`, `oauth_refresh_failed`,
`oauth_sealing_key_unset`, etc. The agent-facing surface follows
existence-leak avoidance (Q-8): admin errors never reveal whether a
name exists; per-agent errors are generic.

## Explicit HTTP grants

Use [the standalone setup](docs/development/getting-started.md) for a runnable local
reference API and an ordinary customer HTTP service. New agents start with no
HTTP grants. Explicitly grant current connections and select accounts; new
registrations never inherit authority. Existing installations need the
[reviewed finite migration](docs/concepts/migrating-account-bindings.md).
[Activation and lifecycle changes](docs/changes/explicit-http-grants.md)
explain saved-but-pending writes, destination reapproval and denial repair.

## Configuration reference

```yaml
listen:
  host: "127.0.0.1"
  port: 9200
  auth_mode: bearer | mtls | both
  admin_socket:
    path: "/var/run/locksmith/admin.sock"
  admin_https:                # optional; v2.0.0+
    enabled: true             # default false: block is ignored
    host: "0.0.0.0"           # default 127.0.0.1
    port: 9201
    auth_mode: bearer | mtls | both
    cert_path: "..."
    key_path: "..."
  mtls:                       # required when auth_mode != bearer
    ca_bundle_path: "..."
    server_cert_path: "..."
    server_key_path: "..."

operator_credentials_path: "/etc/locksmith/operators.yaml"

database:
  path: "/var/lib/locksmith/locksmith.db"

audit:
  retention_days: 90
  sweep_interval_seconds: 3600
  jsonl_path: "/var/log/locksmith/audit.jsonl"   # optional mirror
  jsonl_max_bytes: 104857600
  jsonl_keep_files: 14

operational_log:              # Phase J; defaults shown
  retention_days: 30
  sweep_interval_seconds: 3600

credential_store:             # Phase J; needs LOCKSMITH_CREDENTIAL_SEALING_KEY
  tombstone_retention_days: 7
  orphan_grace_seconds: 3600
  sweep_interval_seconds: 3600

egress_proxy: "http://127.0.0.1:8888"
egress:
  mode: pipelock             # pipelock | external

logging:
  level: info

shutdown:
  drain_window_seconds: 30

# Pre-Phase-E `tools:` block is still accepted for backward compat;
# entries are migrated into the registrations table at first boot
# (legacy_bootstrap shim). New deployments rely on
# the seed catalog + admin API instead.
tools: []
```

Every key, its default and the environment variables are in the
[configuration file reference](docs/reference/config.md).

## Security model

- **Credential confinement**: provider API keys never leave locksmith.
  Agent processes literally don't hold them.
- **Per-agent identity**: every agent has its own bearer; revoke is
  per-agent.
- **ACL enforcement**: hot-path `tool_allowlist` / `tool_denylist`
  check before any upstream contact.
- **Audit trail**: every request → one structured row (SQLite + JSONL
  mirror). `auth_method` (bearer / mtls), `auth_mode` (none / header /
  bearer / oauth_*), `oauth_session_id` for forensic correlation.
- **Sealed creds at rest**: provider keys via `SecretRef::FromFileSealed`
  (systemd-creds / openssl-sealed); OAuth refresh tokens via AES-GCM
  with `LOCKSMITH_OAUTH_SEALING_KEY`; `stored_*` credentials via AES-GCM
  with the independent `LOCKSMITH_CREDENTIAL_SEALING_KEY` (separate
  blast radius; values are never returned on any read).
- **Header stripping**: agent-sent `Authorization` / `x-api-key` are
  stripped before forwarding, defense-in-depth even when the
  registration is `auth: none`.
- **mTLS** (feature flag): client-cert authentication on the agent
  listener and admin HTTPS — independent settings.

## Deployment

```
       ┌──────────┐
agent ─┤  bearer  ├─► locksmith :9200 ─┬─► egress proxy ──► Internet   (egress.mode: pipelock)
       └──────────┘                    ├─► Internet                   (egress.mode: external)
                                       └─► LAN services               (egress: direct)
```

This repository ships two ways to run the daemon:

- **Native systemd service**: copy the hardened unit template in
  [`dist/systemd/`](dist/systemd/locksmith.service.template) and fill in
  its placeholders.
- **Incus edge**: [edge packaging](docs/operator/edge-packaging.md)
  (`dist/edge/`) renders hardened systemd units for Incus system
  containers from a site file you keep privately, optionally with a
  classifier sidecar and companion services such as brokers.

Routes marked `egress: proxied` leave according to `egress.mode`:

- `pipelock` sends them through the egress proxy named by `egress_proxy`.
  Pipelock enforces a host allowlist only in its `strict` mode.
- `external` sends them straight to the upstream; your firewall or network
  policy enforces egress.

With neither `egress.mode` nor `egress_proxy` set, proxied routes fail
with 503. See [egress and inspection](docs/concepts/egress-and-inspection.md).

## Documentation

Start at the [documentation index](docs/README.md). It splits the docs by
audience:

- **Operators**: the [guide journeys](docs/guide/README.md), then the
  [operator how-tos](docs/operator/README.md), including
  [egress modes and content inspection](docs/concepts/egress-and-inspection.md).
- **Agent developers**: [`docs/agents/`](docs/agents/)
  covers wiring agents (Hermes, OpenClaw or your own) to Locksmith.
- **Reference**: [`docs/reference/cli-reference.md`](docs/reference/cli-reference.md)
  (the full `locksmith` CLI surface), the
  [wire contract](docs/reference/wire-contract.md) and the
  [error envelope](docs/reference/error-envelope.md).
- **Contributors**: [`docs/development/`](docs/development), including the
  [bounded MCP transport prerequisite](docs/development/mcp-transport.md).
- **Historical**: [`docs/archive/`](docs/archive/) holds the 2.x spec,
  design notes, plans and the original pre-v2 `SPEC.md`. They record
  earlier designs and do not describe current behaviour.

## Development

```bash
# All gates (CI runs all three; clippy is -D warnings).
cargo test --all
cargo clippy --all-targets -- -D warnings
cargo fmt --check

# Single test binary or single test.
cargo test --test admin_https_mtls_e2e_test
cargo test --test proxy_suite streaming_passthrough_test::

# Audit-write benchmark.
cargo bench --bench audit_write_bench

# Run daemon against the example config (it names /run, /var/lib and /etc
# paths; for a local run use the config in docs/guide/01-install.md).
target/release/locksmithd --config config.example.yaml
```

SQLite migrations are embedded at compile time via `migrations/*.sql`
and applied by `migrations::open_and_migrate` on daemon startup. No
external migration tool to run.

## License

MIT — see [LICENSE](LICENSE).

Release binaries include third-party code under permissive licenses. Each release lists them in
`THIRD-PARTY-NOTICES.txt`. The vendored rmcp SDK in `crates/mcp-transport/vendor/rmcp` is Apache-2.0.
