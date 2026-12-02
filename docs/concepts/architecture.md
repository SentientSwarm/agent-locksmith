# Architecture (user-level)

How agent-locksmith composes at runtime — the user-level mental model
of what happens when you start the daemon and send it a request.

The full architecture document, in arc42 form, is [`docs/architecture.md`](../architecture.md).
New design sections go in [`docs/architecture.md`](../architecture.md), not on this page.

The historical 2.x engineering spec, which explains old task tags, is
[`docs/archive/v2/SPEC.md`](../archive/v2/SPEC.md); it is not current.

OAuth exchanges persist against a non-reused incarnation and token version;
late results cannot overwrite a replacement or return uncommitted credentials.
Revoke invalidates pending writers without waiting for their network lock.
See the [custody contract](../development/oauth-custody.md) and
[recovery/0010 upgrade](../operator/oauth-recovery.md); crash-safe rotation remains separate.

## The daemon

`locksmithd` runs one process with two concurrent surfaces:

```
                  ┌─────────────────────────────────────────┐
                  │                                         │
                  │   Agent listener (TCP)                  │
   agent ──HTTPS──┤   :9200 (default)                       │
   bearer/mtls    │   • /api/{tool}/{*path}  proxy hot path │
                  │   • /tools, /models       discovery     │
                  │   • /skill                personalised  │
                  │   • /skill/{name}         one skill     │
                  │   • /livez, /readyz       health probes │
                  │                                         │
                  │   Admin listener (UDS)                  │
   operator ──UDS─┤   /var/run/locksmith/admin.sock         │
   bearer         │   • /admin/operator/{agents, bootstrap_tokens, tools, models, infra, oauth, audit}
                  │   • /admin/agent/{status, rotate, register, deregister, tools}
                  │                                         │
                  │   Optional: admin HTTPS (M4)            │
                  │                                         │
                  └─────────────────────────────────────────┘
```

Both listeners share one process, one SQLite pool, one audit fanout.

## The agent's request flow

When an agent calls `POST /api/anthropic/v1/messages` with
`Authorization: Bearer lk_...`:

```
1. axum routes the request to proxy::proxy_handler
   ↓
2. auth::auth_middleware validates the bearer
     against AgentRepository (BearerAuthenticator).
     Stamps AgentIdentity into request extensions.
     Failure → 401 invalid_credential
   ↓
2a. Audit write health (AGENT-251): while the database takes no writes
     → 503 audit_unavailable, no dispatch (see below).
   ↓
3. M9 ACL gate: identity.allows_tool(name)
     Failure → 403 tool_not_allowed + audit row
   ↓
4. Current HTTP admission (DB-backed):
     Read agent lifecycle, reviewed finite grants, registration and selection
     in one SQLite snapshot. Missing/null/unreviewed policy grants nothing.
     Missing/disabled registration → 404; never fall through to YAML.
     Persisted/runtime registration mismatch → 503 connection_not_active.
   ↓
5. Explicit account admission:
     Missing selection → 403 tool_not_allowed; audit account_binding_missing.
     Use only this snapshot's selected binding, never the template.
     Policy checks, in this order, both read in that same snapshot and both
     before the rate limit, credential resolution or dispatch:
     a. Optional route request policy (AGENT-412): method + canonical path
        against allow/deny rules; deny wins. Outside it, a method-override
        header or a non-canonical path → 403 request_not_allowed; invalid
        stored policy → 503 request_policy_invalid.
     b. Optional per-binding upstream method policy: deny wins;
        unlisted/nonliteral methods → 403 method_not_allowed.
     Absent policies are unrestricted.
     Unavailable selected source → 503; no upstream dispatch.
     For selected OAuth, require a nonempty session label and consistent
     metadata across bindings sharing that registration/label.
     Resolve that session; missing/degraded/unsealable → safe 503.
     Expired access token → inline refresh under the session lock.
   ↓
6. Header strip: agent's Authorization, x-api-key, host
     plus the target's own auth header (defense-in-depth).
   ↓
7. Credential injection from the selected binding only:
     None     → nothing (explicit operator choice).
     Header/Bearer → resolve selected environment/stored/1Password reference.
     OAuth    → selected session's access token.
   ↓
8. Egress route:
     egress: proxied  → egress.mode pipelock (default when egress_proxy
                        is set): through the egress proxy; https
                        upstreams tunnel via CONNECT, http upstreams
                        are sent as absolute-form requests.
                        egress.mode external: straight to upstream; the
                        surrounding infrastructure enforces egress.
                        Neither configured: 503 egress_proxy_unconfigured
                        and an egress_unenforced security audit event.
     egress: direct   → straight to upstream
   ↓
9. Stream the response back to the agent.
   ↓
10. Apply M7 response controls if configured:
      max_size_bytes, content_type_allowlist, redaction_patterns.
   ↓
11. Emit one AuditEvent → SQLite + (optional) JSONL mirror.
```

See [egress and inspection](egress-and-inspection.md) for what
each egress mode enforces and what content inspection can and cannot catch.

Steps 1–11 happen per request. Discovery (`/tools`, `/models`) and the
skills (`/skill`, `/skill/{name}`) are not part of this flow. Authenticated
discovery reads the agent's admission snapshot from SQLite
(`src/registrations/admission.rs`); `/skill/{name}` reads nothing. None of
them contacts an upstream or resolve a credential (see
[Agent guidance and service skills](#agent-guidance-and-service-skills-agent-414)).
The audit row is the operator's
single source of truth for who-called-what-when. `/tools`, `/models` and
personalized `/skill` show current finite eligibility and runtime activation.
They can report `account_selected`, but never attest source health. A saved
admin write whose refresh fails reports failure/pending and denies the affected
route; unrelated matching routes remain usable. Config-only discovery is labelled
`configuration_only`. Already-admitted requests may finish after authority changes;
new admissions use current persisted state. There are no identityless
requests: legacy mode was removed in 3.0.0 (AGENT-297). See
[explicit account bindings](../changes/explicit-account-bindings.md) for repair.

## When the database stops taking writes

The audit row is the record of each request, so Locksmith does not proxy
a request it cannot record (AGENT-251; see
[ADR-fail-closed-on-audit-write-health](../adr/fail-closed-on-audit-write-health.md)).
An `AuditRepository` keeps one shared write-health flag:

- A failed audit insert through `record`, the path proxied requests use, sets it.
- So does a failed write probe: every 2 seconds the daemon rewrites the
  single row of `db_write_probe` (migration 0029). The probe notices a
  failure when no traffic arrives. A probe that takes longer than 5 seconds
  counts as a failure.
- Only a write that began after the latest failure, and succeeded, clears
  it. While the flag is set, the probe writes an audit row instead, because
  an in-place rewrite can succeed on a nearly full disk while audit inserts
  still fail. Failed attempts leave nothing; a successful one is a
  `security` row with event `database_writes_recovered`, which records the
  recovery (an outage that flaps can record several). That row is small: a disk with room for it but not for a larger
  audit row can still clear the flag, and each time it does, requests are
  admitted until the next audit insert fails.

While the flag is set:

- `/readyz` answers `503 {"status": "not_ready", "reason": "database_unwritable"}`.
  `/livez` stays 200: the process is up, and restarting it does not fix a
  filesystem.
- Every `/api/*` request is refused with `503 audit_unavailable` after
  authentication and before the ACL gate (step 2a above). Nothing is
  sent upstream. The refusal itself
  cannot be audited.
- One `ERROR` log line on stderr (or `logging.file`) names the failed
  write and the SQLite error when the flag is set, and one `INFO` line
  says so when it clears. Neither carries a credential.

The flag is checked before dispatch, and only a failed write probe or
audit write sets it. A request that passes the check before then can
still reach its upstream, even one that arrives after the disk fails.
Its audit row is lost. The window ends when the failure is recorded, not
when the disk fails, and every later request is refused until the flag
clears. The response the upstream already sent is still returned,
because withholding it would invite the agent to retry an action the
upstream has already taken.

A daemon started while its database takes no writes has two main
outcomes. If opening or migrating the database fails, it exits non-zero with
`database: <error>`, for example `disk I/O error` when SQLite cannot open
the WAL index (extended code 4618). The message carries no path. Under a
supervisor that restarts it, each attempt logs the same error until the
filesystem recovers. If the database opens but the first write probe
fails, the daemon starts with the flag set: `/readyz` is not ready, `/api/*`
is refused, and the state clears by itself once writes succeed. A write
that fails in the seed catalog load or the legacy `config.tools` bootstrap
also exits non-zero, with that step's own error.

The `/mcp/{connection}` path does not consult the flag. A native
`tools/call` fails closed on its own record instead: it commits an
`mcp_admitted` audit row before the call goes upstream and refuses if that
commit fails. That commit does not update the flag. The other native rows,
lifecycle and terminal diagnostics, are best-effort and are not checked
against it.

## Composition root: `daemon::run`

`src/daemon.rs::run` is the only place where state gets wired up.
Read it first if you're contributing code. It does (in order):

1. Parse + validate `AppConfig`. Refuse a config without
   `listen.admin_socket`, `database.path` or `operator_credentials_path`
   before taking the state lock (legacy mode was removed in 3.0.0).
2. Construct `Arc<ArcSwap<AppConfig>>`, the one config snapshot the agent
   router and AdminService share. The YAML file is read once, at startup;
   see [Changing configuration](#changing-configuration).
3. Resolve `tool.auth.value: SecretRef` for legacy config.tools entries
   (env vars + sealed files + Vault/AWS stubs).
4. **Build admin substrate**:
   - Open SQLite pool, run migrations.
   - Construct repositories (AgentRepository, BootstrapTokenRepository,
     AuditRepository, RegistrationRepository, OauthSessionRepository).
   - Run **seed loader** (Phase E.7) — populate registrations from
     `/etc/locksmith/seed/catalog.yaml`.
   - Run **legacy_bootstrap** — migrate any pre-Phase-E `config.tools`
     entries into the registrations table with `seed=false`.
   - Build the in-memory `Catalog` cache from the registrations table.
   - Resolve registration env vars into the resolved_creds map.
   - **Build OAuth runtime** (when `LOCKSMITH_OAUTH_SEALING_KEY` is set):
     `OauthSessionRepository`, `RefreshLockMap`, spawn the background
     refresh task.
   - Construct `AdminService` + `BearerAuthenticator` +
     `OperatorAuthenticator`.
5. Probe the database with one write, then spawn the **write probe**
   (AGENT-251; see [above](#when-the-database-stops-taking-writes)) and
   the **audit retention sweeper** (T3.5).
6. Bind agent listener (TCP for bearer, TLS for mTLS).
7. Bind admin UDS listener.
8. Optionally bind admin HTTPS listener.
9. Optionally bind bootstrap-only listener (M6 / C-4).
10. Wait for SIGTERM/SIGINT; shut down both listeners within the drain window.

## State that survives restarts

Anything that needs to outlive `locksmithd` lives in the SQLite DB:

```
locksmith.db
├── agents              — identity + finite reviewed ACL + expiry/revocation
├── bootstrap_tokens    — pre-issued enrollment tokens
├── audit               — every request + admin write
├── registrations       — kind-discriminated catalog (Phase E)
├── agent_credential_overrides — explicit per-agent selected source references
├── binding_method_policies — optional upstream method policy per binding (ADR-0001)
├── route_request_policies  — optional request policy per HTTP route (ADR-0006)
├── registrations_meta  — seed version + migration receipt/revision bookkeeping
└── oauth_sessions      — sealed OAuth tokens (Phase F)
```

Not yet documented here: `credential_secrets` (sealed stored credentials),
`operational_logs`, `rate_limits`, `db_write_probe`, `integration_definitions`,
the OAuth consent tables (`oauth_consent_attempts`, `oauth_consent_clients`),
the route backend tables (`registration_backends`, `backend_bindings`,
`route_switch_guard`), and the native MCP tables (`registration_instances`,
`native_observations`, `native_reviews`, `native_grant_sets`,
`native_tool_grants`).

The audit table can also mirror to a JSONL file (rotating, size-capped)
so the audit log survives volume recreation.

A route's service is not a table: an operator who sets one stores it as
`metadata.service` on the `registrations` row, so it needs no migration (see
[Agent guidance and service skills](#agent-guidance-and-service-skills-agent-414)).

## What's built into the binary

Agent guidance is not state. The skill texts under `skills/` in the repo
are embedded at build time (`src/skill.rs:10`, `src/skill.rs:24`), so each
binary serves the text of its own version and only a new binary changes
it. Nothing in the database or the YAML config edits it.

## What's transient (in-memory only)

- `resolved_creds` — `Arc<ArcSwap<HashMap<String, SecretString>>>`.
  Built at startup from env vars + sealed files. Refreshed when an
  admin write touches a registration.
- `Catalog` — `Arc<ArcSwap<Catalog>>`. In-memory mirror of the
  registrations table. Refreshed by admin writes.
- `OauthRuntime` — sealing key + session repo + refresh lock map +
  shared HTTP client.
- `ResponseControls` cache — compiled regex patterns per tool.
- `ClientPool` — cached `reqwest::Client` per (name, timeouts, egress).

## Changing configuration

Locksmith reads its YAML config file and `operator_credentials_path` once, at
startup. There is no `SIGHUP` handler and no `config reload` command. To apply
an edit to either file, restart `locksmithd`. Startup validates the whole file
(`deny_unknown_fields`) and refuses to start on any error, so check a changed
file on a disposable instance or keep the previous copy to roll back.

Everything held in the database changes live through the admin API (CLI over
the admin socket or admin HTTPS), with no restart:

- tools, models and infra registrations (`locksmith tool|model|infra`);
- agents, bootstrap tokens, ACLs, grants and account bindings;
- per-agent and operator credentials, OAuth sessions and consent;
- integration definitions and native MCP review.

Files the daemon re-reads on its own: the `listen.mtls.blocklist_path`
file (every `blocklist_reload_interval_seconds`) and the CRL from
`listen.mtls.crl_url` (every `crl_refresh_interval_seconds`), and the same
pair under `listen.admin_https.mtls` for operator certificates. Their paths,
and every TLS certificate and key, still need a restart to change.

Legacy `config.tools` entries are migrated into the registrations table at
startup. After that, manage those tools through the admin API; an edit to
`config.tools` does not change an existing registration.

## Auth surfaces are independent

Three auth surfaces, each picks its own mode:

| Surface | Modes | Notes |
|---|---|---|
| Agent listener | `bearer \| mtls \| both` | `listen.auth_mode` |
| Admin UDS | bearer only | Socket mode `0660`, plus the token |
| Admin HTTPS (optional) | `bearer \| mtls \| both` | `listen.admin_https.auth_mode` |

You can run agents on bearer + admin HTTPS on mTLS, or vice versa.
The settings are independent.

## What stays the same as v1.x → v2.0.0

- The §4.7.9 wire envelope shape:
  `{"error": {"type": "...", "code": "...", "message": "..."}}`.
- Existence-leak avoidance (Q-8): admin errors don't reveal whether
  a name exists; agent errors are generic.
- `M5 secret resolution` — sealed-file, Vault, AWS stubs continue to
  exist for config-only paths; DB-backed routes do not use YAML fallback.
- `M7 response controls` — size cap, content-type allowlist, regex
  redaction. Apply uniformly across catalog and legacy paths.
- Audit shape (additive `auth_mode` + `oauth_session_id` fields).

## See also

- [`getting-started.md`](../development/getting-started.md) — first-contact.
- [`cli-reference.md`](../reference/cli-reference.md) — every subcommand.
- [`operator/edge-packaging.md`](../operator/edge-packaging.md) — systemd
  units in Incus containers, rendered from a private site file.
- [`concepts/`](./) — kind taxonomy, agent identity + ACL,
  trust boundary, error envelope.
- [`docs/archive/v2/SPEC.md`](../archive/v2/SPEC.md) — historical 2.x spec;
  explains task references (T1.x, T2.x, …).

## Binding method policy (AGENT-339)

The operator owns optional upstream method policies; the daemon stores them in
SQLite alongside explicit bindings and reads them at admission. Changes through
the [operator CLI/API](../reference/cli-reference.md#upstream-method-policy)
apply live. Credential replacement preserves a policy, while deleting a binding
removes it. Existing routes have no policy after upgrade. No new process or
network connection is involved. See [ADR-0001](../adr/0001-binding-method-policy.md)
for the contract and tradeoffs. This scoped description is based on
`agent-locksmith@031c742` plus the AGENT-339 change on this branch.

## Route request policy (AGENT-412)

A route seals one credential for every agent it serves, and some credentials
can do far more than those agents need. The operator can fence such a route
with an optional request policy: `allow` and `deny` rules, each a method set
and a path pattern of literal segments, `*` (one segment) and a final `**`
(the rest of the path). A request passes only if it matches an allow rule and
no deny rule.

Who owns what:

- **The operator** sets, shows and clears the policy live, through
  `locksmith tool|model request-policy` or
  `/admin/operator/{tools,models}/{name}/request-policy` on the admin socket or
  admin HTTPS. Each write replaces the whole policy, and each write or
  refused write on an existing route writes a `request_policy_changed` audit
  row (`denied` with `details.code` when refused).
- **The route** owns the policy, not a binding: it applies to every agent the
  route admits, including bindings added later. It lives in
  `route_request_policies` (migration 0030), one row per route, removed only by
  a clear or by deleting an operator-owned route (a delete only disables a
  route still flagged as seeded, so its policy stays). Route PUT, disable/enable, key rotation,
  seed reload, backend switches and restarts keep it. Changing the route's
  protocol away from `http` is refused (409 `request_policy_present`) until the
  policy is cleared.
- **The proxy** reads the policy in the admission snapshot (step 5a above) and
  refuses with 403 `request_not_allowed`, a `request_policy_denied` security
  audit row and an Info operational-log line, before the binding method policy,
  the rate limit, credential resolution and dispatch. It never normalizes a
  path: under a policy, a path with any character outside the RFC 3986
  unreserved set (so anything percent-encoded), dot or empty segments or a
  trailing slash, or a request with a method-override header, is refused. A stored policy that
  no longer validates fails closed with 503 `request_policy_invalid`, and the
  route drops out of discovery until the operator sets or clears it.
- **Agents** see the policy as `request_policy` in `/tools` and `/models`.
  The personalized `/skill` adds a "Request policy for `<connection>`"
  subsection after the HTTP connections table for a tool route, or after the
  Model connections table for a model route: "Allowed requests", plus
  "Refused requests" when there are deny rules.

No new process, listener or network connection is involved. The fence sees
only method and path, so it can't tell GraphQL reads from writes (all
`POST /graphql`) or see a body or query parameter that overrides the method
(`_method` on a `POST`). A deny fence holds only against the paths it names,
so it must name every upstream alias or case variant for a resource (literals
match case-sensitively), and deny rules must end in `**` where the upstream
accepts `/` inside a parameter. Locksmith never follows an upstream redirect,
so a 3xx can't carry an allowed request on to a path the policy refuses. See
[ADR-0006](../adr/0006-route-request-policy.md) for the contract, its limits
and the alternatives considered.

## Agent guidance and service skills (AGENT-414)

An agent learns how to use Locksmith, and the services behind its routes,
from skills that Locksmith serves. What matters most here is that one source,
the repo's `skills/` directory, feeds every surface, and that one resolver
decides which service a route fronts.

- **`skills/` is the source.** `skills/locksmith/` is the generic skill (its
  `SKILL.md` plus `references/`). `skills/locksmith-{codex,github,linear,slack}/`
  are the service skills. All follow the Agent Skills format, checked by
  `qa/tests/test_skills.py`. The binary embeds them with `include_str!`
  (`src/skill.rs:10`, `src/skill.rs:24`). The personalized `/skill` also
  renders short generated sections from `src/skill/personal.rs`: the route
  list, call recipes and native diagnosis.
- **The service resolver** (`Service::effective`,
  `src/registrations/service.rs:89`) names an `http` route's service. An
  explicit `metadata.service` wins. Otherwise the upstream host decides
  (`api.github.com`, `slack.com`, `files.slack.com`, `api.linear.app`), and
  then a codex profile. Native MCP routes never resolve. A
  `metadata.service` outside the four values, or on a native route, is
  refused: route PUT with 400 `invalid_metadata`, and a seed catalog holding
  one stops the daemon at startup.
- **Discovery fields.** `/tools` and `/models` add `service` and `skill` (the
  path `/skill/locksmith-<service>`) to each route that resolves
  (`src/registrations/api.rs:80`).
- **`GET /skill/{name}`** (`src/app.rs:519`) serves one embedded skill,
  `locksmith` or a service skill, with the same bytes for every caller. It
  is auth-optional and `public, max-age=86400`. Any other name is 404
  `not_found`.
- **The personalized `/skill`** reads both listings, tools and models
  (`src/app.rs:651`). It lists model routes beside tool routes, names each
  route's service guide, and inlines each reachable service's skill once
  after the connection policy (`src/skill/personal.rs:127`).

The operator's only part is `metadata.service`, needed for a host the
resolver doesn't infer (a GitHub Enterprise server, the git route on
`github.com`, a stub). No new process, listener, table or network connection
is involved. See [ADR-0007](../adr/0007-agent-guidance-and-service-skills.md)
for the decision, its costs and the alternatives considered.

## Slack workspace credential ingestion (AGENT-340)

An HTTP tool can declare `metadata.slack_team_id` (`tool put --slack-team-id`).
Route and per-agent sealed bearer writes then verify `auth.test` before storing
the token, using the route's egress and CA policy. Refusals preserve the prior
key. The immutable expectation belongs to the route, while the credential
selection still belongs to the binding. See the [scoped architecture](slack-workspace-architecture.md)
and [ADR-0002](../adr/0002-slack-workspace-ingestion.md) for the contract, race
boundary and limits. D-001 remains responsible for the broader Slack model.

## Architecture decisions

The decisions these sections rest on are indexed in [section 9 of the architecture document](../architecture.md#9-architecture-decisions).
