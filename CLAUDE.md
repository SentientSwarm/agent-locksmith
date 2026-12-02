# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Working branch

`main` is the integration branch. Create short-lived feature/fix/docs branches
from current `origin/main` and land them on `main` by fast-forward, with no
pull request, after the tiered local checks and a two-engine
[local review](docs/development/review.md), including for docs-only and
test-only changes. `develop` is retired. Optional
`release/<major>.<minor>` branches stabilize a release while new work continues
on `main`. See [Branching and releases](docs/development/branching.md); historical
`docs/archive/v2/` branch instructions are superseded. Read Cargo.toml and tags for
version/release state. This policy does not authorize publication.

Recent phase shipments:

- **Phase G** (v2.1.0): per-agent credential overrides + OAuth
  session labels. `agent_credential_overrides(agent_id, registration)`
  table; `oauth_sessions` PK extended with `session_label`.
- **Phase G2** (v2.2.0): codex `ChatGPT-Account-ID` header
  injection. Locksmith decodes the access-token JWT at OAuth
  bootstrap/refresh, extracts `chatgpt_account_id`, stores it on the
  session row, and injects the header on `/backend-api/codex/*`
  upstream calls. Migration 0006 adds `oauth_sessions.account_id`.
- **Phase G3** (v2.3.0): codex Responses API body fixup. When the
  upstream is codex AND the path ends with `/responses`, locksmith
  inspects the request body and injects/overrides three required
  fields: `store: false`, `stream: true`, `instructions: <default>`.
  Bodies up to the route's `body_limit_bytes` (413 over; 3.0.0 replaced
  the old 1 MiB cap, AGENT-248). Audit captures
  `details.codex_body_fixup` when fixup happened.
- **Phase G4** (v2.4.0): codex required-header injection
  (`OpenAI-Beta: responses=experimental` + `originator: <agent>`).
  Forces `OpenAI-Beta`; preserves agent-supplied `originator` else
  injects `AgentIdentity.name` (`locksmith-proxy` is a defensive
  fallback; every request has an identity since 3.0.0). After G4,
  agents can call codex through locksmith with only `Authorization`
  and a minimal body — locksmith owns every codex-specific wire piece.
  See `docs/concepts/oauth-flow.md` for the end-to-end flow.
- **Phase G5** (v2.5.2): codex `max_output_tokens` strip. The codex
  Responses backend rejects `max_output_tokens`; `codex_body::fixup`
  now removes it alongside the G3 store/stream/instructions fixups.
- **v2.5.0 / v2.5.1**: Phase H operator guide (1Password setup) +
  personalized `/skill` catalog-read fix (WEM-334).
- **Phase I** (v2.6.0, pairs with a companion proxy-stack release): codex
  seed-upstream `/backend-api/codex` suffix fix (catalog 2.2.0, #90)
  so seed-default deployments trigger the G2–G5 codex behaviors. Agent
  endpoints reach hermes agents through locksmith as ordinary
  `kind=model` registrations (no taxonomy change — agents-stack
  ADR-0007); the ingress itself is config-only. Design:
  `agents-stack/docs/spec/v0.4.0-agent-connectivity.md`.
- **Upstream CA trust** (v2.7.0): optional `tls.upstream_ca_bundle`
  config adds a private/internal CA to reqwest's roots so locksmith can
  verify HTTPS upstreams behind an internal CA. Enables an internal MCP
  passthrough (deployment-side MCP registrar script).
  Adds roots only; never disables verification.
- **Query-string forwarding** (v2.7.1): `proxy_handler` re-attaches the
  inbound query string (`req.uri().query()`) to the upstream URL — axum's
  `{*path}` capture excludes it, so query-driven GETs (ComfyUI
  `/view?filename=...`, paginated/filtered REST APIs) reached the upstream
  stripped and 404'd. Regression test `test_proxy_forwards_query_string`.
- **Phase J** (v2.8.0, agents-stack ADR-0008 / spec v0.6.0): credential
  custody backends + operational-log stream.
  - `stored_header` / `stored_bearer` — locksmith seals the value at rest
    (`credential_secrets`, migration 0007) under a second, independent
    key `LOCKSMITH_CREDENTIAL_SEALING_KEY`. Set via
    `PUT /admin/operator/{kind}/{name}/credential` or the per-agent
    `.../credentials/{registration}/credential`; reveal-never (reads
    return `secret_ref` + `set_at` only). Unresolvable → loud
    `503 credential_unresolved`, never a stripped forward.
  - `op_header` / `op_bearer` — `op://` references resolved by
    `secret::OpResolver` at startup and resynced (incrementally) after
    every catalog or per-agent-override change; never per request.
  - `operational_logs` (migration 0008) — secret-free operational
    events, separate from audit, queried via `GET /admin/operator/logs`.
  - Credential-store sweeper GCs sealed values nothing references
    (after `credential_store.orphan_grace_seconds`) and hard-deletes
    tombstoned rows past `credential_store.tombstone_retention_days`.

The authoritative stack-level docs live at `agents-stack/docs/`:

- `agents-stack/docs/spec/v0.2.0.md` — formal as-built design (Phase E + F + G + G2 + G3 + G4).
- `agents-stack/docs/prd/v0.2.0.md` — user-facing requirements.
- `agents-stack/docs/adrs/0004-kind-taxonomy.md` — kind enum decision.
- `agents-stack/docs/adrs/0005-oauth-credentials.md` — OAuth design (Phase F + G2 + G3 + G4 addenda).

Start at `docs/README.md`. `docs/architecture.md` is the arc42 architecture document and `docs/adr/` holds its ADRs. Operator journeys are at `docs/guide/`; the
rest of the user docs are split into `docs/operator/` (task pages and
runbooks), `docs/concepts/`, `docs/agents/` (agent-integration recipes),
`docs/reference/` and `docs/changes/`.
`docs/archive/` is historical: the 2.x engineering spec
(`docs/archive/v2/SPEC.md`, with `SPEC.state.md`), its handoff, design
notes and plans. They explain old task tags but do not describe current
behaviour.

**Ignore `docs/archive/SPEC.md`.** It's the deprecated M0-era "Secure Agent Proxy (SAP)" document — the project was renamed to agent-locksmith and v2 explicitly removed the `/llm/*`, `/mcp/*`, `/a2a/*` namespaces and the wire-level scanner sidecar described there. It's kept only for archaeology and carries a deprecation banner at the top.

## Common commands

Use the [tested build recipe](docs/development/build-identity.md#build-with-the-tested-recipe).
Rust 1.94.0 selects the tested compiler, not an MSRV. Optimized builds are
validated locally on macOS ARM64; other platforms remain unproved. The native
commands below preserve `target/release` paths.

```bash
# Build (release)
cargo +1.94.0 build --locked --release --bins
# binaries: target/release/{locksmith,locksmithd}

# Tests + lint (CI runs all three; clippy is -D warnings)
cargo test --all
cargo clippy --all-targets -- -D warnings
cargo fmt --check

# Full CI, locally (GitHub Actions is off). Before deploys, nightly, and
# for migration/schema changes; see docs/development/local-ci.md.
# Runs .github/workflows/ci.yml (test + qa-smoke) at one commit.
python3 scripts/ci-local.py --rev <sha> [--post-status]

# Single test binary / single test
cargo test --test admin_https_mtls_e2e_test
cargo test --test proxy_suite streaming_passthrough_test::  # one module of a suite
cargo test path::to::module::test_name                 # for unit tests in src/

# Python contract tests in tests/*.py (release, license, doc checks): neither
# ci.yml nor ci-local.py runs them, so run the ones your change touches by hand.
# Those reading ci.yml need `uv run --with pyyaml`; *_live_test.py needs its env.
uv run --with pyyaml python3 tests/release_workflow_test.py

# The docs lint (sentences over 25 words fail) runs in ci.yml's qa-smoke job, so
# a doc edit can fail local CI. Run it after any docs/ change:
uv run -q --no-project --with pytest --with pyyaml python3 -m pytest -q qa/tests/test_docs_lint.py

# Audit-write benchmark (criterion)
cargo bench --bench audit_write_bench

# Run daemon against the example config (tools degrade unless env vars are
# set). It names /run, /var/lib and /etc paths; for a local run use the
# config in docs/guide/01-install.md.
GITHUB_TOKEN=... ANTHROPIC_API_KEY=... TAVILY_API_KEY=... \
  target/release/locksmithd --config config.example.yaml

# Operator CLI — UDS by default, HTTPS via --admin-url / LOCKSMITH_ADMIN_URL
target/release/locksmith agent list
LOCKSMITH_ADMIN_URL=https://host:9201 LOCKSMITH_CA_BUNDLE=ca.crt \
  target/release/locksmith agent list
```

SQLite migrations under `migrations/` are embedded and applied on daemon startup via `migrations::open_and_migrate`; there is no external migration tool to run.
Adding one means bumping `LATEST` in `tests/support/latest_migration.rs`: every upgrade test expects that version, and a plain `cargo test` fails until it matches `migrations/`. The upgrade tests themselves need prior daemon binaries, so only `scripts/ci-local.py` runs them; run it before landing a migration.

## Two-binary layout

`Cargo.toml` declares two binaries from one crate:

- **`locksmithd`** (`src/main.rs`) — the daemon. Loads YAML config, wires telemetry + shutdown coordinator, calls `daemon::run`.
- **`locksmith`** (`src/cli/main.rs`) — operator + agent self-service CLI. Talks to the daemon over the admin UDS or admin HTTPS. Subcommands: `agent`, `bootstrap`, `bootstrap-operator` (offline; mints operator credential), `tool` / `model` / `infra` (catalog management — Phase E.4), `oauth` (Phase F.4), `audit`, `export`, `mtls`, `status`, `rotate`. Exit codes are SPEC §4.7.2 (0/1/2/3/4/5).

Library code (everything in `src/lib.rs`) is shared between both binaries and the integration tests in `tests/`: six grouped suite binaries plus 33 standalone ones (see `docs/development/local-ci.md#test-binaries`; `autotests = false`, so a new file must be added to a suite or `Cargo.toml`).

## Runtime architecture

`daemon::run` (in `src/daemon.rs`) is the single composition root. Everything below is wired from there:

1. **Shared config** — `Arc<ArcSwap<AppConfig>>`. The agent router and the AdminService both observe the same snapshot. Nothing stores to it after startup: the YAML is read once, and config edits need a restart (see `docs/concepts/architecture.md#changing-configuration`). The `deny_unknown_fields` schema is in `src/config.rs`.
2. **Credential resolution** — two paths converge into one `ResolvedCreds` map:
   - **`config.tools` legacy path**: `secret::SecretResolver` resolves each `tool.auth.value: SecretRef` at startup. Backends in `src/secret/`: `EnvBackend` (incl. legacy `${VAR}` strings), `FileSealedBackend` (systemd-creds-decrypted files; rejects group/world-readable), Vault + AWS stubs.
   - **Phase E registrations path**: after seed_loader + legacy_bootstrap populate the registrations table, `secret::resolve_registration_creds_sync_env_only` walks `AuthSpec::Header` / `AuthSpec::Bearer` entries and resolves their env vars into the same map. OAuth registrations skip this path (their tokens live in the `oauth_sessions` cache).

   Tools whose secrets fail to resolve are inactive (degraded per INF-4) but the daemon still boots.
3. **Admin substrate** (required: the daemon refuses to start without `listen.admin_socket`, `database.path` and `operator_credentials_path`, before it takes the state lock) — opens the SQLite pool (`migrations::open_and_migrate`), constructs `AgentRepository`, `BootstrapTokenRepository`, `AuditRepository`, `RegistrationRepository` (Phase E), `OauthSessionRepository` (Phase F, when `LOCKSMITH_OAUTH_SEALING_KEY` is set), the `BearerAuthenticator` (for agents), the `OperatorAuthenticator` (loaded from `operator_credentials_path`), and the `AdminService`. Runs the seed loader (Phase E.7) and the `legacy_bootstrap` shim (config.tools → registrations migration). The audit repository is **shared** with the agent listener so proxy and admin writes hit the same SQLite pool and JSONL mirror.
4. **Retention sweepers** — independent tokio intervals that co-terminate with the shutdown signal: audit (bounded `DELETE WHERE ts < cutoff`), operational logs (Phase J), and the credential store (Phase J — tombstones unreferenced sealed values past the orphan grace window, then hard-deletes tombstoned rows past retention; runs only when `LOCKSMITH_CREDENTIAL_SEALING_KEY` is set). The Phase J `OpResolver` is also built here and synced from the catalog + per-agent overrides before traffic starts.
5. **Agent listener** — switches on `listen.auth_mode`:
   - `Bearer`: plain TCP + axum.
   - `Mtls` / `Both`: TLS-terminated TCP via `agent_listener::bind_and_serve_mtls`. The handshake verifies client certs against `listen.mtls.ca_bundle_path`; the resolved peer cert is stamped into request extensions for `auth::auth_middleware` to consume. `MtlsAuthenticator` (in `src/mtls/`) maps cert identity (CN → SAN_DNS → SAN_URI) to an agent row, applies CRL + local blocklist, and emits `auth_method=mtls` audit rows.
6. **Admin UDS listener** — at `listen.admin_socket.path`. AdminService handlers live in `src/admin/service.rs`; the UDS shim is `src/admin/uds.rs`.
7. **Admin HTTPS listener** (M4, off by default) — same `UdsState` / handlers, different transport. Supports `Bearer`, `Mtls`, or `Both` independently of the agent listener. Operator client certs map to operators via `OperatorRecord.cert_identity`.
8. **Native MCP lifecycle** — `/mcp/{connection}` uses current agent identity, typed registrations and explicit connection selections. The root consumes the accepted bounded session manager through one process pool. N1 supplies the session boundary. `native_authority` provides bounded operator observation/review/grants and current per-agent listing plus committed dispatch for manual None/live StoredBearer and deliberate owner-selected controlled OAuth. See [controlled OAuth](docs/operator/native-oauth.md) for its limited profile, access-only custody, renewal and migration 0017 costs; docs/development/native-dispatch.md covers pinning/deadlines and docs/development/native-protected-context.md covers fixed context, truthful schemas and phase diagnostics. See [native MCP architecture](docs/development/native-mcp.md) and [operator preparation](docs/development/native-tool-review.md) for migrations 0011/0014, finite budgets, shutdown ownership and remaining gates.
9. **Bootstrap-only listener** (M6 / C-4) — separate single-endpoint TLS listener for agent enrollment that doesn't require operator credentials.
10. **OAuth refresh task** (Phase F, when `LOCKSMITH_OAUTH_SEALING_KEY` is set) — `tokio` task scanning `oauth_sessions` for tokens nearing expiry; refreshes via `oauth::refresh::run`. Per-session `Mutex<()>` (`RefreshLockMap`) prevents racing with on-demand proxy refresh.

Both listeners share one `ShutdownCoordinator` with a configurable drain window (`shutdown.drain_window_seconds`, default 30s).

## Agent request flow (the proxy hot path)

Router is built by `app::build_app_full_with_oauth` in `src/app.rs`:

```
/livez, /health, /readyz, /version             unauthenticated
/skill                                         auth-optional (personalised when bearer present)
/skill/{name}                                  auth-optional; one embedded skill (skills/), never personalised
/tools                                         agent-authenticated; kind=tool, ACL-filtered
/models                                        agent-authenticated; kind=model, ACL-filtered
/mcp/{connection}                             current AgentIdentity; native lifecycle only
/api/{tool_name}/{*path}                       agent-authenticated; bearer or mtls
                                               → proxy::proxy_handler
/api/{tool_name}/ , /api/{tool_name}           upstream root, same pipeline (AGENT-290)
                                               → proxy::proxy_root_handler
```

(`kind=infra` registrations have no agent-facing surface — operator-only via `/admin/operator/infra/*`.)

`proxy::proxy_handler` (`src/proxy.rs`):

1. Reads `auth_method` + `agent_public_id` from request extensions stamped by `auth::auth_middleware`. `AgentIdentity` carries `id: i64` (Phase G — used for the agent-credential override lookup).
2. **M9 ACL gate**: when `AgentIdentity` is in extensions, calls `identity.allows_tool(name)`. Failure → 403 `tool_not_allowed` + `authz_denied` audit row (M9 / B1).
3. **D4 authoritative admission**: DB-backed requests read current agent lifecycle/finite reviewed ACL, registration and account selection in one joined SQLite snapshot (`registrations::admission`). A disabled (still granted) route returns 404 `tool_not_found` and never uses YAML. A deleted route returns 403 `tool_not_allowed`, like an unknown name: migration 0009's `registration_deleted_authority` trigger drops it from reviewed allowlists, so the M9 gate refuses first. Full persisted/runtime row mismatch returns 503 `connection_not_active`. Legacy config resolution exists only without a registration repository.
4. **D1 selected account**: `proxy::admission` materializes only the binding from that snapshot via `selection::apply_spec`; missing binding returns 403, unavailable metadata/source returns 503. No template fallback. Explicit None still needs a reviewed finite grant and selection. New authority writes validate current enabled HTTP targets atomically. Migration 0009 clears grants/bindings on registration delete/recreate or upstream/egress change. The successful read is the admission boundary; already-admitted work may finish.
5. **Phase F.5 OAuth resolution**: when `target.auth` is `ProxyAuth::Oauth`, calls `resolve_oauth_token` with `target.oauth_session_label` (from the explicit selection, including a literal `default` label) to materialize the access token from `oauth_sessions(name, label)` (with inline refresh on expiry). Failures map to 503 envelope codes (`oauth_session_missing`, `oauth_refresh_failed`, `oauth_sealing_key_unset`).
5a. **Phase J custody resolution**: `stored_*` targets fetch + unseal from `credential_secrets` (`resolve_stored_credential`); `op_*` targets read the `OpResolver` cache. Any failure → 503 `credential_unresolved` with a distinct audit cause and an operational-log warn.
6. Strips agent-sent `Authorization` and `x-api-key` headers, plus the target's auth header (defense against agent override). Always strips even when `auth: none`.
7. Injects only the explicitly selected credential for authenticated agent requests. Header/bearer values were read from the selected env, stored values unsealed from the selected handle, and op values read from the selected cache. OAuth uses the selected mechanism/client/endpoints/label, with full cross-binding consensus before cached-token use or refresh. Missing/degraded/conflicting sources fail with 503 and never try another account. The legacy cache is not agent authority.
7a. **Phase G2 codex header injection**: when `ProxyAuth::Oauth.account_id` is `Some(_)` and `is_chatgpt_codex_upstream(target.upstream)` matches (`/backend-api/codex` substring, case-insensitive), adds `ChatGPT-Account-ID: <account_id>`. Silent skip otherwise. An agent-sent `ChatGPT-Account-ID` is always stripped on Codex routes, so the upstream sees the session's value or none. The account_id was extracted from the access-token JWT at bootstrap/refresh by `oauth::jwt::extract_chatgpt_account_id` and stored in `oauth_sessions.account_id`.
7b. **Phase G3 codex body fixup**: when `is_chatgpt_codex_upstream(target.upstream)` AND `request_path_ends_with_responses(ctx.request_path)` both match, calls `codex_body::fixup` on the request body. Injects `store: false`, `stream: true`, `instructions: <default>` if missing; overrides `store`/`stream` if set wrong; preserves user-supplied `instructions`. Bodies up to the route's `body_limit_bytes` (413 over via `record_codex_body_too_large`); only top-level fields are parsed (AGENT-355). Non-JSON bodies pass through. `RequestCtx.codex_body_fixup` records what changed; surfaces in audit `details.codex_body_fixup` when non-noop.
7c. **Phase G4 codex required headers**: when `is_chatgpt_codex_upstream(target.upstream)` matches (any path, not just `/responses`), forces `OpenAI-Beta: responses=experimental` (agent's value stripped during forward loop). Injects `originator: <agent-name>` from `AgentIdentity.name` if the agent didn't supply their own (`"locksmith-proxy"` remains only as a defensive fallback; every proxied request has an identity since 3.0.0). Preserves agent-supplied `originator`.
8. Routes through `egress_proxy` (CONNECT proxy / Pipelock) when `target.egress: proxied`; otherwise direct.
9. Applies `ResponseControls` (M7) when the tool has a `response:` block: `max_size_bytes` (with streaming truncation marker via `SizeCappedStream`), `content_type_allowlist`, `redaction_patterns` (regex; cleartext is **never** logged — audit stores `pattern_id`, match count, and SHA-256 hash).
10. Emits one `AuditEvent` per request. Phase F adds `details.oauth_session_id`; Phase G adds `details.auth_source` (`agent_override` on authenticated selected requests; legacy authless paths may retain `registration_default`) and `details.oauth_session_label`. `details.auth_mode` covers `none` / `header` / `bearer` / `oauth_pkce` / `oauth_device_code` / `config` / `config_absent`. Audit query results LEFT JOIN `agents` to surface `agent_name` alongside `agent_public_id` (G.0).

`/livez` is liveness (`/health` is its legacy alias). `/readyz` checks startup tool dependencies and database writability: while the database takes no writes it reports `database_unwritable` and the proxy refuses with 503 `audit_unavailable` before dispatch (AGENT-251, `src/repo/write_health.rs`). It does not attest every per-agent binding; selected source failures can return 503 on a ready instance.

## Module map

```
src/
  main.rs                  locksmithd entry
  lib.rs                   public module surface
  daemon.rs                composition root (read this first)
  app.rs                   axum router + AppState
  proxy.rs                 hot path: header strip, credential inject, egress, response controls
  auth.rs                  agent-auth middleware (bearer + mtls dispatch, stamps extensions)
  auth_v2/                 BearerAuthenticator (agents) + OperatorAuthenticator (operators)
  mtls/                    MtlsValidator (webpki) + CrlStore + Blocklist + MtlsAuthenticator
  admin/                   AdminService (handlers) + uds + https + bootstrap_listener + uds_client
  agent_listener.rs        TLS-terminated TCP serve loop for auth_mode=mtls/both
  repo/                    AgentRepository, BootstrapTokenRepository, AuditRepository (sqlx)
  audit_sink.rs            JsonlSink (size-rotating mirror)
  secret/                  SecretRef + SecretResolver + Env / FileSealed / Vault / AWS backends
  response_controls.rs     M7: size cap, content-type allowlist, regex redaction
  config.rs                deny_unknown_fields YAML schema (ListenConfig, ToolConfig, AuditConfig, …)
  migrations.rs            embeds migrations/*.sql; open_and_migrate(path) → SqlitePool
  client_pool.rs           reqwest client cache keyed by egress mode + timeouts
  cli/                     locksmith CLI: client.rs (UDS/HTTPS), commands/{agent,audit,bootstrap,bootstrap_operator,export,infra,model,mtls,oauth,registration,self_svc,tool}.rs
  definitions/             Strict offline definition schema/API; immutable revisions and disabled pins
  registrations/           Phase E: kind enum, AuthSpec, validators, RegistrationRepository, Catalog cache, seed_loader, legacy_bootstrap, admin api
  registrations/service.rs AGENT-414: Service resolver (explicit metadata.service, else upstream host, else codex profile); names the /skill/locksmith-<svc> for /tools, /models and /skill
  skill.rs, skill/         /skill + /skill/{name}: embeds skills/ via include_str!; personal.rs renders the personalized form and inlines service skills
  oauth/                   Phase F + G + G2: SealingKey (AES-GCM), OauthSessionRepository (label-aware + account_id), refresh task + RefreshLockMap, jwt.rs (chatgpt_account_id extraction), admin handlers
  codex_body.rs            Phase G3: pure-functional fixup() for codex /responses request bodies — inject store:false / stream:true / instructions, top-level parse only
  repo/agent_creds.rs      Phase G: AgentCredentialRepository — per-agent credential overrides keyed on (agent_id, registration)
  shutdown.rs              ShutdownCoordinator + drain window
  telemetry.rs             tracing-subscriber JSON setup
  deprecation.rs           one-shot warnings for legacy config shapes
skills/                    Agent guidance source (ADR-0007): locksmith/ (generic SKILL.md + references/) and locksmith-{codex,github,linear,slack}/ service skills, Agent Skills format
tests/                     integration tests: *_suite.rs group files by path; standalone binaries in Cargo.toml
benches/audit_write_bench  criterion bench — validates A-2 / INF-26 audit throughput
migrations/                SQLite schema (embedded into the binary)
seed/catalog.yaml          Phase E.7: bundled default registrations (15 entries at catalog 2.3.0)
dist/systemd/              hardened unit template (NoNewPrivileges, ProtectSystem=strict, …)
dist/examples/             smallstep mTLS + sealed-secrets worked examples
docs/guide/                Operator journeys, in order
docs/{operator,concepts,agents,reference,changes}/  User docs by kind
docs/archive/              Historical: v2 SPEC, PRD, HANDOFF, design notes, plans
```

## Conventions worth knowing

- **Secrets discipline.** Anything secret rides in `secrecy::SecretString` (zeroized on drop). It must never appear in log fields, error messages, HTTP responses, audit rows, or test fixtures committed to the repo. The redaction subsystem hashes cleartext into audit, never the cleartext itself.
- **Unfixed weaknesses stay out of the repo.** This repo is public. A security weakness you find in the code goes to a private Linear issue only. Keep it out of `docs/`, ADRs, commit messages and any pushed branch until the fix lands. Two such notes in a pushed doc once took a history squash and a branch deletion to remove.
- **`deny_unknown_fields`** is on every config struct. Adding a field means a schema change — bump tests in `tests/config_*` and the example config alongside.
- **No config hot reload.** The YAML config and operator credentials file are read once at startup; any edit needs a restart. Database-backed state (registrations, agents, grants, bindings, credentials, OAuth, definitions) changes live through the admin API. Only the mTLS blocklist file and the CRL refresh on their own. Config reload (SPEC C-18, T2.20) is not implemented.
- **Auth surfaces are independent.** Agent listener (`listen.auth_mode`) and admin HTTPS (`listen.admin_https.auth_mode`) each pick `bearer | mtls | both` separately. The UDS admin listener authenticates by token only: the operator token on `/admin/operator/*`, the agent token on `/admin/agent/*` except `register`, and the bootstrap token in the body of `register`. The socket's `0660` file mode is the OS gate, and the admin socket checks no peer uid.
- **Audit is one schema, two sinks.** Every event goes through `AuditRepository::record`, which writes to SQLite and optionally appends to a size-rotating JSONL mirror. New event types extend `EventClass` / `event` strings — keep them stable; runbooks and CLI queries grep against them.
- **Two lockfiles, one shipped.** Release binaries build from the root `Cargo.lock`. `crates/mcp-transport/Cargo.lock` serves only that crate's standalone CI step, so take any claim about shipped dependency versions (CHANGELOG, docs) from the root lock.
- **Cloud routing.** Tools mark `egress: proxied` (preferred) or legacy `cloud: true` to route through `egress_proxy` (typically Pipelock). LAN tools use `egress: direct` and bypass the CONNECT proxy.
- **Keep `HttpAdmission` small.** It is held inside deeply nested native-dispatch futures, and the debug daemon has little stack to spare there: adding about 50 bytes inline overflowed it ("fatal runtime error: stack overflow" in `native_dispatch_process_test refresh::`). Box anything new on it, and run `native_dispatch_process_test` after changing the admission snapshot (its `refresh::` cases need only `python3`; `LOCKSMITH_NATIVE_PYTHON` enables the Python SDK half of the clients case). `native_suite` does not cover it.
- **Timing failures under load are usually contention.** Daemon tests and the release gate fail on timing when the host is busy, for example with `PoolTimedOut` in `open_and_migrate`, a daemon that isn't live within its readiness deadline, or a sweeper timeout. Another checkout's tests or `scripts/ci-local.py` running alongside are the usual cause. Check `uptime` before treating such a failure as a regression, and run `scripts/release-gate.py` after local CI rather than at the same time. Inside a full `ci-local.py` run, `native_compact_process_test` (its boundary cases) and `explicit_binding_smoke_test` (its 20 s fixture deadline) fail this way too. A different binary failing on each run, each passing alone at the same commit, is contention. The same test failing again is a regression.
- **Local CI doesn't queue.** `scripts/ci-local.py` holds one lock per clone (keyed by its git common dir, so its worktrees share it) under `$LOCKSMITH_CI_CACHE`, default `~/.cache/locksmith-ci/`; separate clones don't block each other. A second run in the same clone exits at once with "another local CI run holds …/lock". That is not a CI result: wait for the other run to finish, then run again.
- **The doc-citation test sees only tracked files.** `qa/tests/test_doc_citations.py` lists the files it checks with `git ls-files`, so a new, untracked case file with a bad citation passes it locally and fails local CI. Run `qa/tests` after `git add`.
- **Comments.** Existing source comments often cite SPEC tasks (`T6.5`, `INF-3`, `D-10`, `R-N6`, etc.) — those tags map to `docs/archive/v2/SPEC.md` / `PRD.md`. Preserve that vocabulary when adding new code so future archaeology stays cheap.

## Stack-root context

The parent `agents-stack/AGENTS.md` and `agents-stack/CLAUDE.md` apply at the meta-repo level (cross-repo orchestration, `stack.py`). Implementation work belongs in this sub-repo; this CLAUDE.md takes precedence over the stack root for everything inside `agent-locksmith/`.

## Explicit account cutover verification

`cargo test --test explicit_binding_smoke_test -- --nocapture` runs actual
disposable daemon/CLI SM01–SM05, executes marked user setup/upgrade blocks, checks
receiving X/X/Y and zero-dispatch failures, and stops/restarts for offline
migration. See [smoke contract](docs/development/explicit-account-bindings-smoke.md)
and [change notes](docs/changes/explicit-account-bindings.md). Full source
matrices remain in focused Rust tests. The same target covers D4 finite migration,
activation failure/restart, name lifecycle and an independently configured customer
API. It runs the shipped Python reference API (Python 3 required). See
[HTTP grant changes](docs/changes/explicit-http-grants.md). Provider
compatibility remains outside local smoke; the two baseline D4 findings are historical.
