---
system: agent-locksmith
template: arc42, with C4 level 1 and 2 views
status: all twelve sections written 2026-12-02; open areas are in Not yet documented
describes: "SentientSwarm/agent-locksmith@2c78202"
updated: 2026-12-02
owner: John Stanford
decisions: docs/adr/
---

# agent-locksmith: architecture

This document follows the [arc42](https://arc42.org) template, with diagrams in
[C4](https://c4model.com) notation at levels 1 (context) and 2 (containers). C4 level 3 is
left out on purpose: component design is in the code, and a code graph can draw it on demand.
The diagrams are Mermaid flowcharts that use C4 element types in their labels.

The document was seeded from AGENT-465, from the user-level page
[docs/concepts/architecture.md](concepts/architecture.md). That page stays as the mental model
for operators: what happens when you start the daemon and send it a request. The design story
for a general reader is the blog post [Credentials agents can read](blog/credentials-agents-can-read.md), which is still a draft. Every `file:line` citation
refers to `ee0beeb`, the commit named in the front matter.

This version has all twelve sections. [Not yet documented](#not-yet-documented) lists the areas
that no section covers yet and the decisions that have no ADR.

## 1. Introduction and goals

### 1.1 Requirements overview

Agent-locksmith exists so that an agent can use an upstream service without ever holding the
credential for it. The operator stores the credential, or a reference to it, in Locksmith. The
agent holds only its own token. Locksmith checks that the agent may use the route and injects the credential on the way out. While the database takes writes, it records one audit row for the request.

Locksmith ships as two binaries from one crate. `locksmithd` is the daemon. `locksmith` is the
command-line client for operators and for agent self-service. The table below names the capabilities and
the binary, route or command that carries each one.

| Capability | Where |
|---|---|
| Proxy agent requests to an upstream, with the credential injected | `/api/{tool_name}/{*path}`, `/api/{tool_name}` (`src/app.rs:525-532`, `src/proxy.rs`) |
| Discover the routes and models an agent may call | `/tools`, `/models` (`src/app.rs:523-524`) |
| Serve agent guidance from the embedded skills | `/skill`, `/skill/{name}` (`src/app.rs:516-522`, `skills/`) |
| Serve native MCP to agents | `/mcp/{connection}`, `/mcp/{connection}/compact` (`src/app.rs:492-496`) |
| Manage routes, agents, grants, account bindings and credentials | Operator admin API on the admin UDS, `/admin/operator/*`; `locksmith tool`, `model`, `infra`, `agent` |
| Reach the admin API over the network | Optional admin HTTPS listener, same handlers as the UDS (`src/admin/https.rs`) |
| Enroll a new agent with a bootstrap token | `POST /admin/agent/register` on the admin listeners and, for mTLS-only deployments, on the optional bootstrap listener (`src/admin/uds.rs:235-242`, `src/admin/bootstrap_listener.rs:1-14`) |
| Record and query what happened | Audit rows, `GET /admin/operator/audit`; operational logs, `GET /admin/operator/logs` (`src/admin/uds.rs:311-314`) |
| Hold OAuth sessions and refresh their tokens | `locksmith oauth`, the refresh task, `oauth_sessions` (`src/oauth/`) |
| Keep static credentials in one of three custody modes | Environment variable (`header`, `bearer`), sealed at rest (`stored_header`, `stored_bearer`), 1Password reference (`op_header`, `op_bearer`) |
| Report health | `/livez`, `/health`, `/readyz`, `/version` (`src/app.rs:501-504`) |

### 1.2 Quality goals

These qualities shape the design, in priority order. When two of them pull against each
other, the higher one wins. A request that Locksmith refuses costs an agent a retry. A
credential an agent can read costs far more, so refusing is the cheaper failure.

| Priority | Quality goal | What it means here |
|---|---|---|
| 1 | Credentials never reach agents or logs | The proxy strips the agent's own `Authorization` and `x-api-key` headers before it injects the selected credential (`src/proxy.rs:888-892`). Secrets ride in `secrecy::SecretString`, and the admin API answers a stored credential write with its `secret_ref` handle, never the value (`src/admin/stored_credential.rs:220`, `src/registrations/api.rs:916`). The limits are in §3 and §11. |
| 2 | Proxied requests are authorized, and audited or refused | While the write-health flag records that the database takes no writes, the proxy refuses new `/api/*` requests with `503 audit_unavailable` (`src/proxy.rs:506-510`). A request already past that check when the database fails can lose its row, and `/mcp` isn't gated. The proxy then applies the agent's tool ACL (`src/proxy.rs:514`, `src/auth_v2/agent.rs:50-62`), whose default is no access. |
| 3 | Operator control is live, with no restart, for database state | Admission reads the agent, grant, route and selected account in one SQLite snapshot per request (`src/registrations/admission.rs:1-22`). The YAML config, the operator credentials file and TLS files need a restart. |
| 4 | Refusals are predictable and documented | Errors that Locksmith's handlers raise on the agent `/api` routes and the admin API use one envelope with stable `code` values, described in the [error envelope](reference/error-envelope.md). Native MCP answers JSON-RPC errors inside a session. Its own transport refusals, such as an ingress limit or a deadline, are HTTP JSON with a `code` and a `message` and no `type`. An upstream's own error body isn't wrapped in the envelope. |

### 1.3 Stakeholders

| Who | Expects |
|---|---|
| Operator | Install, route and credential management that takes effect without a restart, and an audit trail they can query |
| Agent developer | A route that works with only the agent's own token, and a refusal that says which rule applied |
| Agent | One stable base path per route, the same wire shape as the upstream, and guidance at `/skill` |
| Contributor | A single composition root (`src/daemon.rs`), strict config, and tests that name the behaviour they guard |
| Security reviewer | One place where credentials are resolved, a stated trust boundary, and no secret in any log or response |
| Upstream service owner | Requests that arrive only through Locksmith, with a credential issued to that route, subject to the route's request policy |

## 2. Constraints

Some of the design is chosen, and some is forced by where Locksmith runs and who can read the
repository. These are the forced parts.

| Constraint | Consequence |
|---|---|
| One process with an embedded SQLite database, no external database | State lives in one file in WAL mode (`src/migrations.rs:28-45`). Migrations are embedded and run at startup. A database that takes no writes stops new `/api` proxying (§1.2). |
| The daemon refuses to start without an admin socket, a database path and an operator credentials file | Every proxied request has an agent identity, since 3.0.0 (`src/daemon.rs:84-100`). There is no anonymous mode. |
| The YAML config is read once at startup, and every config struct denies unknown fields | A config edit needs a restart, and a typo fails startup (`src/config.rs:10-11`). Database state changes live through the admin API. |
| Rust 1.94.0 is the tested compiler | Builds use the recipe in [build identity](development/build-identity.md). The version selects the compiler and isn't a minimum supported version. |
| The repository is public | Docs, ADRs and tests name no private host, organization or deployment. Decisions first recorded in private notes are restated as ADRs here. |
| GitHub Actions is off | The gates are local CI and a two-engine local review, and changes land on `main` without a pull request ([branching](development/branching.md), [local CI](development/local-ci.md)). |
| Egress control is not Locksmith's to enforce alone | Under `egress.mode: pipelock`, a route marked `egress: proxied` goes through the configured egress proxy. Under `external`, Locksmith connects directly and assumes, without checking, that the network enforces egress. With neither a mode nor a proxy, a proxied route is refused (`src/config.rs:67-76`, `src/client_pool.rs:35-45`, `:260-269`). |
| Upstream providers decide what a credential can do | Locksmith can only narrow a credential, with a route's request policy ([ADR-0006](adr/0006-route-request-policy.md)). It can't grant a scope the provider doesn't offer. |

## 3. Context and scope

```mermaid
flowchart LR
  agent["Agent<br/>[Software System, external]<br/>a program with its own token or certificate"]
  op(["Operator<br/>[Person]"])
  ls["agent-locksmith<br/>[Software System]<br/>proxy, admin API, audit, credential custody"]
  up["Upstream HTTP APIs and model providers<br/>[Software System, external]"]
  mcp["Native MCP servers<br/>[Software System, external]"]
  oauth["OAuth authorization servers<br/>[Software System, external]"]
  egress["Egress proxy<br/>[Software System, external]"]
  opcli["1Password<br/>[Software System, external]"]
  ca["mTLS CA and CRL<br/>[Software System, external]"]
  agent -- "calls routes with its own token" --> ls
  op -- "manages routes, agents, credentials" --> ls
  ls -- "forwards with the injected credential" --> up
  ls -- "streamable HTTP" --> mcp
  ls -- "token exchange and refresh" --> oauth
  ls -- "CONNECT, for proxied routes" --> egress
  egress --> up
  ls -- "resolves op:// references" --> opcli
  ca -- "trust anchors, revocation list" --> ls
```

The central fact is that the agent never holds the upstream credential. It authenticates to
Locksmith with a bearer token or a client certificate. Locksmith holds, or can resolve, the
credential for the route and puts it on the outbound request. Locksmith never gives it to the agent, and writes it to no log, audit row or response of its own. An upstream that reflects its request headers is outside that guarantee. An agent is a program, as the [glossary](reference/glossary.md) defines it.

The repository ships a systemd unit and an Incus container recipe. The admin API is reachable over the UDS and, if enabled, over admin HTTPS. [Trust boundary](concepts/trust-boundary.md) states who holds what.

| Neighbour | Exchanged |
|---|---|
| Agent | Requests to `/api/<route>/...` and `/mcp/<connection>`, with a bearer token or client certificate. Responses stream back, subject to the route's response controls and content inspection. |
| Operator | Admin API calls, over the UDS by default or over HTTPS, with an operator credential. Operators also edit the YAML config and restart the daemon. |
| Upstream HTTP APIs and model providers | The agent's request with auth headers stripped and the selected credential added. Content inspection can redact the request body, and a Codex `/responses` body is rewritten. The response goes back to the agent, and a response control or content inspection can cap, redact or block it. |
| Native MCP servers | Locksmith holds bounded sessions to the server. It exposes only the tools an operator reviewed and granted to the agent, at `/mcp/<connection>`. |
| OAuth authorization servers | Token exchange when an operator bootstraps a session, and refresh when a token nears or passes expiry. Tokens are sealed at rest. |
| Egress proxy | A CONNECT tunnel for HTTPS upstreams, or an absolute-form request for HTTP ones, on routes marked `egress: proxied`. |
| 1Password | `op read` calls that resolve `op://` references at startup and after each catalog or binding change, never per request. |
| mTLS CA and CRL | The CA bundle that validates client certificates, and a revocation list that the daemon refreshes on its own (`src/mtls/mod.rs:1-12`). |

## 4. Solution strategy

Locksmith puts one authenticated, audited choke point between agents and upstream services. Through
Locksmith, an agent reaches a service only by a route, and a route carries the credential that the
agent's account binding selects. Making Locksmith an agent's only path needs network controls on the agent's host. Everything else follows from keeping that path short and
checking it fully.

Four decisions give that strategy its shape.

- **Snapshot admission.** The shipped daemon admits a request only from a current database
  snapshot. A revoked grant or disabled route takes effect on the next request.
- **Loud credential resolution.** Credentials are resolved before dispatch. An unresolved
  credential is a `503`, never a forward without it.
- **Fail closed on audit.** The daemon watches whether the database takes writes. While it
  doesn't, new `/api/*` requests are refused, because a request it can't record shouldn't go out.
  The flag is set when a write probe or an audit insert fails, so a short window comes first (§6.5).
- **Layered narrowing.** The agent's tool ACL applies first, then the route's request policy,
  then the binding's method policy. Each can refuse a request, and no layer undoes another's refusal.

Three of the four have ADRs today. The second is in
[ADR-credential-custody-backends](adr/credential-custody-backends.md), and for OAuth sessions in
[ADR-oauth-credentials](adr/oauth-credentials.md). The third is in
[ADR-fail-closed-on-audit-write-health](adr/fail-closed-on-audit-write-health.md). The fourth is in
[ADR-0001](adr/0001-binding-method-policy.md) and [ADR-0006](adr/0006-route-request-policy.md).
The first is not yet recorded; see [Not yet documented](#not-yet-documented).

| Quality goal | Approach |
|---|---|
| Credentials never reach agents or logs | Strip inbound auth headers, inject only the selected credential, hold values as `SecretString`, seal stored values under a key separate from the OAuth key (`src/secret/credential_sealing.rs`), resolve `op://` references off the hot path (`src/secret/op_resolver.rs:71-108`) |
| Proxied requests are authorized, and audited or refused | One middleware authenticates bearer and mTLS identities (`src/auth.rs:24`). The write-health flag, tool ACL and snapshot admission run before dispatch. While the database takes writes, one audit row per request goes to SQLite and an optional JSONL mirror. |
| Operator control is live for database state | The catalog, grants and bindings live in SQLite and are read per request. The in-memory credential map and catalog are refreshed when an admin write touches them. |
| Refusals are predictable and documented | One envelope with stable codes and intentionally generic messages for the errors Locksmith's handlers raise on `/api` and the admin API, JSON-RPC errors inside a native MCP session, and plain `code` and `message` bodies for its own transport refusals ([error envelope](reference/error-envelope.md)) |

## 5. Building block view

Locksmith divides along audience. One crate builds two binaries. The daemon, `locksmithd`, serves
agents and operators. The CLI, `locksmith`, is a client of the daemon's admin API, plus a few
offline commands that work on local files and the database file. All durable runtime state, apart from the config, operator credentials and mTLS files in §5.3, is in one
SQLite database. An optional JSONL file copies the audit rows. The daemon has up to five listeners, one for each
kind of traffic, so the agent listener carries no admin route. This division is a decision
without an ADR yet; see [Not yet documented](#not-yet-documented).

What matters most here is §5.2. Agents, operators and scripts depend on those interfaces. A change
to one is an architectural change. §5.3 says who writes each artifact and who may change it later.

### 5.1 Containers

The diagram shows the containers and the systems around them. An agent sends its proxy traffic to
the agent listener. Operators, and agents that enroll or rotate a token, use the admin API. The CLI
reaches the daemon through the admin API only. Scanner sidecars behind a Unix socket aren't drawn; see
[Not yet documented](#not-yet-documented).

```mermaid
flowchart LR
  agent["Agent<br/>[Software System, external]"]
  op(["Operator<br/>[Person]"])
  subgraph ls["agent-locksmith [Software System]"]
    cli["locksmith CLI<br/>[Container: Rust binary]<br/>operator and agent self-service commands"]
    daemon["locksmithd<br/>[Container: Rust binary]<br/>agent listener, admin UDS, admin HTTPS, bootstrap listener, consent callback listener"]
    db[("SQLite database<br/>[Container: SQLite]<br/>one file in WAL mode")]
    jsonl["Audit JSONL mirror<br/>[Container: JSONL file]<br/>optional"]
  end
  up["Upstream HTTP APIs and model providers<br/>[Software System, external]"]
  mcp["Native MCP servers<br/>[Software System, external]"]
  oauth["OAuth authorization servers<br/>[Software System, external]"]
  egress["Egress proxy<br/>[Software System, external]"]
  opcli["1Password<br/>[Software System, external]"]
  ca["mTLS CA and CRL<br/>[Software System, external]"]
  agent -- "proxy traffic: /api, /mcp, /tools, /models, /skill" --> daemon
  agent -- "self-service: register, status, rotate, deregister, tools, via the admin API" --> daemon
  op -- "runs commands" --> cli
  cli -- "admin API over the UDS or HTTPS" --> daemon
  cli -. "offline migrate-bindings and rekey-credentials open the database" .-> db
  daemon -- "reads and writes" --> db
  daemon -- "appends one line per audit row" --> jsonl
  daemon -- "forwards with the injected credential" --> up
  daemon -- "streamable HTTP sessions" --> mcp
  daemon -- "token exchange and refresh" --> oauth
  daemon -- "CONNECT, for proxied routes" --> egress
  daemon -- "op read" --> opcli
  ca -- "trust anchors, revocation list" --> daemon
```

| Container | Technology | Responsibility | Source |
|---|---|---|---|
| `locksmithd` | Rust binary | Serves the agent proxy, native MCP, discovery and skills, and the admin API. Authenticates callers, admits requests from the database, injects credentials and records audit rows. Runs the background tasks: the OAuth refresh task, the write probe, the operational-log drain, the retention sweepers, the CRL and blocklist refresh, and the broker health prober. `skills/` and `migrations/` are compiled into the binary. | `Cargo.toml:12-19`, `src/daemon.rs:60`, `src/skill.rs:10-41`, `src/migrations.rs:55` |
| `locksmith` | Rust binary | Operator and agent self-service commands. It calls the admin API over the UDS by default, or over admin HTTPS with `--admin-url`. Four commands don't contact the daemon: `bootstrap-operator`, `migrate-bindings`, `rekey-credentials` and `mtls`. | `Cargo.toml:12-19`, `src/cli/main.rs:67-152`, `src/cli/main.rs:178-250` |
| SQLite database | SQLite, one file | Every durable artifact in §5.3 except the files named there. `locksmithd` applies the embedded migrations at startup. Each pool holds up to five handles. The admin substrate opens one pool, and `listen.auth_mode` `mtls` or `both` opens a second for client-certificate lookups. Next to the file the daemon keeps a state lock, `<db>.daemon.lock`. The offline `migrate-bindings` and `rekey-credentials` commands open the database file directly and don't take that lock, so the operator must stop the daemon first. | `src/migrations.rs:28-55`, `src/daemon.rs:404`, `src/daemon.rs:1045`, `src/daemon/state_lock.rs:27-31`, `src/cli/commands/migrate_bindings.rs:28-35`, `src/cli/commands/rekey_credentials.rs:13-22` |
| Audit JSONL mirror | JSONL file, rotated | Written only when `audit.jsonl_path` is set. A copy of each audit row, rotated daily and by size. Writes are best effort, so a failed append never blocks traffic. | `src/audit_sink.rs:1-16`, `src/daemon.rs:1105-1127` |

The operational logs aren't a container. They are the `operational_logs` table in the SQLite
database ([migration 0008](../migrations/0008_operational_logs.sql)), and operators read them at
`GET /admin/operator/logs` (`src/admin/uds.rs:314`).

Native MCP servers aren't containers either. `src/native/` and `crates/mcp-transport` open streamable HTTP sessions to them and
start no process, so the diagram draws them as external systems. The only child process the daemon starts is
`op read`, for 1Password references (`src/secret/op_resolver.rs:43-48`).

The daemon's listeners differ in who may call them and what they serve. The agent listener and the
admin UDS are always on. The others are off until configured.

| Listener | On when | Serves | Caller authentication | Source |
|---|---|---|---|---|
| Agent listener | Always. Default `127.0.0.1:9200` | The agent HTTP surface (§5.2) | `listen.auth_mode`: `bearer` on plain TCP, or `mtls` and `both` on TLS with client certificates | `src/daemon.rs:196`, `src/agent_listener.rs:53`, `src/config.rs:436-442` |
| Admin UDS | Always. The daemon refuses to start without `listen.admin_socket` | The admin API, both namespaces | Socket mode `0660`. The operator bearer token on `/admin/operator/*`, the agent token on `/admin/agent/*`, and the bootstrap token on `register` | `src/admin/uds.rs:354-371`, `src/daemon.rs:84-100` |
| Admin HTTPS | `listen.admin_https.enabled`. Default `127.0.0.1:9201` | The same router as the UDS | TLS. The handshake asks for no client certificate with `bearer`, requires one from every client with `mtls`, and accepts one with `both`. An operator who presents a certificate is authenticated by the certificate's `cert_identity` alone: the operator token isn't read, and a certificate that fails is refused without trying the token. Under `bearer`, or under `both` without a certificate, an operator uses the operator token. Under every mode, agents send the agent token and `register` the bootstrap token, whatever certificate the client presents. Under `mtls` and `both`, an operator certificate is also checked against the blocklist and CRL that `listen.admin_https.mtls` names, when it names them. Any certificate refused after the handshake, revoked or otherwise, is audited as `operator_auth_failure` with `details.reason`. | `src/daemon.rs:576-668`, `src/admin/https.rs:81`, `src/admin/https.rs:133-155`, `src/agent_listener.rs:243-248`, `src/admin/uds.rs:388-449`, `src/auth_v2/operator.rs:216-236`, `src/config.rs:384-426` |
| Bootstrap-only | `listen.bootstrap_only.enabled`. Default `127.0.0.1:9202` | Only `POST /admin/agent/register` | The bootstrap token in the request. No bearer or certificate | `src/admin/bootstrap_listener.rs:36-42`, `src/config.rs:299-318` |
| OAuth consent callback | `oauth_consent` is configured, which needs the OAuth sealing key | The OAuth redirect callback | TLS with a server certificate and no client authentication. Loopback address only | `src/oauth/consent/server.rs:30-60`, `src/oauth/consent/config.rs:42-50`, `src/daemon.rs:1225-1262` |

### 5.2 Interfaces

These interfaces are the contracts between the containers and the people and programs around
them. A change to any of them needs an ADR. Each row names the contract and where its definition
lives. Where the code is the only definition, the row says so.

| Contract | What it fixes | Definition |
|---|---|---|
| Agent HTTP surface and error envelope | `/api/{tool_name}` and `/api/{tool_name}/{*path}` proxy to the route. `/mcp/{name}` and `/mcp/{name}/compact` are native MCP. `/tools`, `/models`, `/skill` and `/skill/{name}` are discovery and guidance. `/livez`, `/health`, `/readyz` and `/version` need no credential, and `/skill` and `/skill/{name}` take one optionally. A bad bearer token on a request without a client certificate is answered by 401, on `bearer` and `both` listeners, with two exceptions. The four endpoints that need no credential ignore the header. A `/mcp` request that fails a transport check, such as a query string or a disallowed `Origin`, gets that refusal first, because the native boundary runs before authentication (`src/app.rs:533-540`, `src/native/ingress.rs:21-45`). Under `mtls`, the TLS handshake requires a client certificate from every client, probes included (`src/agent_listener.rs:243-246`). Errors that Locksmith's handlers raise on `/api` use one JSON envelope with a stable `code`. A request that axum rejects before a handler runs gets axum's own answer instead. Native MCP answers JSON-RPC errors inside a session. Its own transport refusals, such as an ingress limit or a deadline, are HTTP JSON with a `code` and a `message` and no `type` (`src/native/error.rs:9-30`, `src/native/ingress.rs:21-45`). An upstream's own error body isn't wrapped in the envelope. | `src/app.rs:490-543`, `src/auth.rs:24-50`, [wire contract](reference/wire-contract.md), [error envelope](reference/error-envelope.md) |
| Admin API on the UDS and HTTPS | Two namespaces from one router. `/admin/agent/*` takes an agent token, except `register`, which takes a bootstrap token. `/admin/operator/*` takes an operator credential: the operator token, or on admin HTTPS a client certificate that passes the listener's own revocation checks (§5.1). Sub-routers add routes, backends, OAuth sessions, native MCP review and grants, consent and definitions. OAuth routes mount only with the OAuth sealing key, and the stored-credential routes answer 404 without the credential sealing key. `GET /admin/operator/egress/policy` publishes the hosts that proxied routes reach, for the egress proxy. The errors that its handlers raise use the same envelope. A request that axum rejects before a handler runs, such as one with a malformed JSON body, gets axum's own answer instead of the envelope, and so does a request for an unknown path (`src/admin/error_envelope.rs:37-41`, `src/admin/uds.rs:339-347`). There is no standalone endpoint reference. | `src/admin/uds.rs:122-343`, `src/registrations/backends_api.rs:34`, `src/native_authority/api.rs:14`, `src/oauth/consent/api.rs:14`, `src/definitions/api.rs:13`, `src/daemon.rs:1192-1207`, `src/daemon.rs:1257-1265`, `src/admin/uds.rs:328-333`, `src/registrations/api.rs:826-838` |
| CLI and its exit codes | The subcommands and global flags `--socket`, `--admin-url`, `--ca-bundle` and `--format`. Exit codes: 0 success, 1 other failure including HTTP 5xx, 2 usage, 3 missing credential or HTTP 401 and 403, 4 HTTP 404, 5 HTTP 409. The offline `migrate-bindings` command also uses 5 for a conflict and 2 for invalid input, and `rekey-credentials` uses 2 for unusable input and 1 for a failed run. | `src/cli/main.rs:67-152`, `src/cli/client.rs:40-50`, `src/cli/main.rs:202-215`, [CLI reference](reference/cli-reference.md#exit-codes) |
| YAML config schema | One `AppConfig` document. Every config struct denies unknown fields, so a typo fails startup. The daemon reads it once, so a change needs a restart. Before parsing, each `${VAR}` anywhere in the file is replaced from the environment, and an unset variable becomes an empty string. The environment also supplies the two sealing keys, the seed catalog path, `RUST_LOG`, the `OP_*` settings that `op` reads and each credential that a route names with `env_var`. | `src/config.rs:10-58`, `src/config.rs:652-675`, `src/config.rs:688-694`, `src/process_hardening.rs:46-48`, `src/main.rs:44`, `src/oauth/sealing.rs:22`, `src/secret/credential_sealing.rs:25`, `src/registrations/seed_loader.rs:97-103`, [config reference](reference/config.md) |
| SQLite schema and migrations | The schema is the result of 30 embedded migrations, `0001_init.sql` to `0030_route_request_policies.sql`, applied at startup. They are forward-only, and the rollback is a restored backup. The test `tests/support/latest_migration.rs:10` names the expected version. | `migrations/`, `src/migrations.rs:28-55`, `migrations/0001_init.sql:1-2` |
| Audit events | The `audit` table and each JSONL line carry the event time (`ts` in the table, `ts_ms` in the line), `event_class`, `event`, `agent_public_id`, `operator_name`, `tool` (the route name), `upstream_host`, `method`, `path`, `status`, `latency_ms`, `decision`, `auth_method`, `origin_ip` and a free-form `details` object. The table also has `id` and `schema_version`, which the line lacks. `event_class` is `proxy`, `operator` or `security`. `decision` is `allowed`, `denied` or `error`. Event names are strings, which [CLAUDE.md](../CLAUDE.md) asks to keep stable. Operators query them at `GET /admin/operator/audit`. | `migrations/0001_init.sql:47-65`, `src/repo/audit.rs:14-38`, `src/repo/audit.rs:51-74`, `src/audit_sink.rs:140-157`, `src/admin/uds.rs:311`, `src/repo/audit_write.rs:4`, `src/native_authority/dispatch_audit.rs:23` |
| Seed catalog format | A YAML file with a `version` string and a list of `entries`. An entry has a `name`, `kind` and `upstream`. `auth` is required for `tool` and `model` entries, where `auth: {kind: none}` states an authless one, and optional for `infra`. An entry may also carry `description`, `egress`, `timeouts`, `body_limit_bytes`, `metadata`, `protocol` and `mcp`. Unknown fields fail the load. A catalog that can't be read or parsed stops startup, and so does a native MCP entry that points at Locksmith's own listener. The other entry checks run only when the catalog is applied, on a first start or when its `version` is newer than the stored one. A catalog that isn't newer is skipped. A missing file doesn't stop startup. | `seed/catalog.yaml:31-35`, `src/registrations/seed_loader.rs:62-90`, `src/registrations/seed_loader.rs:113-173`, `src/registrations/seed_loader.rs:284-291`, `src/daemon.rs:1063-1077` |
| Operator credentials file and mTLS blocklist file | The CLI produces them and the daemon reads them. `bootstrap-operator` prints an entry for the YAML operators file, and `mtls revoke` appends to the blocklist. The operators file has an `operators` list. Each entry has `name`, `public_id` and `token_hash`, and optionally `scope` and `cert_identity`. An entry with an unknown field fails the load. The blocklist has one hex serial per line, ignores empty lines and `#` lines, and canonicalises serials. Each mTLS listener reads its own file: `listen.mtls.blocklist_path` for the agent listener, `listen.admin_https.mtls.blocklist_path` for admin HTTPS. `mtls revoke` writes the file its `--blocklist-path` names. | `src/auth_v2/operator.rs:51-96`, `src/mtls/blocklist.rs:1-11`, `src/cli/commands/bootstrap_operator.rs:42-66`, `src/cli/commands/mtls.rs:24-31`, `src/cli/commands/mtls.rs:52-81`, `src/mtls/revocation.rs:46-71` |
| Skill files and `/skill/{name}` | Skills are in the Agent Skills format under `skills/` and compiled into the binary. The generic skill is `SKILL.md` plus three reference files, and the personalized form adds a fourth, `personal-http.md`. Each service skill is one `SKILL.md`. `GET /skill` serves the generic skill, or a personalized one for an authenticated agent. `GET /skill/{name}` serves one embedded skill by name. A unit test fails until a new skill directory has its row. | `src/skill.rs:10-48`, `src/app.rs:516-522`, [skill reference](reference/skill-reference.md) |
| Upstream request rewrite | Before it forwards a request, the proxy drops `host`, `authorization`, `x-api-key`, `content-length`, `transfer-encoding`, the selected credential's own header and, on a broker route, the identity header under its default name and its configured one. On a route with a response inspection policy, it sets `Accept-Encoding` to `identity`, whatever the agent sent, to ask for an uncompressed response that inspection can scan. It then adds the selected credential, if the route has one. On a broker route that credential is the route's own key, never a per-agent one, and the proxy also adds the route's identity header with the calling agent's public id. For Codex routes it also forces `OpenAI-Beta`, sets `originator` unless the agent sent one, adds `ChatGPT-Account-ID` when the session has an account id, and rewrites a `/responses` body. On a route with a request inspection policy that redacts, the body is rewritten too. It doesn't strip an agent's own `ChatGPT-Account-ID`; see [ADR-oauth-credentials](adr/oauth-credentials.md). | `src/proxy.rs:674-681`, `src/proxy.rs:833-1068`, `src/proxy.rs:717`, `src/proxy.rs:1024-1062`, `src/proxy/inspect.rs:26-38`, `src/proxy/admission.rs:74-108` |

### 5.3 Ownership of artifacts

The table names who creates each artifact, who changes it later and what it is the source of truth
for. Locksmith never hands an upstream credential to an agent, so no agent writes one. The [concept page](concepts/architecture.md#state-that-survives-restarts)
shows part of the same state as a tree, and its [transient state](concepts/architecture.md#whats-transient-in-memory-only)
section lists what lives only in memory.

| Artifact | Written by | Changed later by | Source of truth for |
|---|---|---|---|
| YAML config | The operator, by hand or with config management | The operator, then a daemon restart | Listeners, auth modes, database and file paths, retention, egress, inspection, the upstream CA bundle, native MCP limits and OAuth consent profiles |
| Operator credentials file | `locksmith bootstrap-operator` prints the entry. The operator saves it | The operator, then a daemon restart | Which operators may call `/admin/operator/*`, as argon2 hashes, and their certificate identities |
| Routes: `registrations`, `registration_instances` | The seed loader (`seed=1` rows), the legacy `config.tools` bootstrap, and the admin API through `locksmith tool`, `model` and `infra`. Triggers create the `registration_instances` row | The operator. A PUT sets `seed` to 0 (`src/registrations/api.rs:698`). The seed loader updates only `seed=1` rows and never deletes one. Other writers are a backend switch, the stored-credential route and definition activation. Deleting a seeded route disables it. Any update bumps the instance revision | The routes: name, kind, upstream, auth template, egress, timeouts, body limit, metadata, protocol and disabled state |
| Bookkeeping: `registrations_meta` | The seed loader records the catalog version. `locksmith migrate-bindings apply` records the account-binding migration revision and receipt | The same two writers | The version of the seed catalog last applied, and whether the offline account-binding migration ran |
| Agents and grants: `agents`, `bootstrap_tokens` | `POST /admin/agent/register` with a bootstrap token, or the operator's `agent` commands. The operator mints bootstrap tokens with `locksmith bootstrap` | The operator (modify, revoke, certificate identity). The agent itself (rotate, deregister). `locksmithd` stamps `last_used_at` after each successful bearer authentication, best effort (`src/auth_v2/agent.rs:183-185`). Revoking an agent empties its allowlist (`src/repo/agent.rs:633-640`). The offline `locksmith migrate-bindings apply` writes the reviewed allowlist. Triggers added in migrations 0009 and 0023 and redefined in 0011 and 0025 remove a route from the `tool_allowlist` of an agent with `grants_reviewed` set, when the route is deleted or recreated, or when its destination, protocol, MCP config or CA changes. A backend switch is exempt. They also remove the route from the scope of a bootstrap token with `grants_reviewed` set | Agent identity, secret hash, expiry and revocation, the tool allowlist and denylist, `grants_reviewed`, the last use time, and each bootstrap token's scope and use |
| Account bindings and policies: `agent_credential_overrides`, `binding_method_policies`, `route_request_policies` | The operator, through `agent set-credential`, `agent method-policy`, the OAuth selection route and the request-policy routes. The offline `locksmith migrate-bindings apply` inserts bindings | The operator. Revoking an agent, by the operator or by the agent's own deregister, deletes its bindings, stashed backend bindings and native grant sets and empties its allowlist in one transaction (`src/repo/agent.rs:633-640`). `agent prune-revoked` does the same for earlier revokes. Triggers clear a binding when its route is deleted or recreated, or when its destination, protocol, MCP config or CA changes. A backend switch stashes and restores bindings itself. A route's request policy goes when its route is deleted, and a trigger refuses to turn a route that has one into a non-HTTP route | Which credential or OAuth session label an agent uses on a route, each binding's method policy, and each route's request policy |
| Route backends and rate limits: `registration_backends`, `backend_bindings`, `route_switch_guard`, `rate_limits` | The operator, through `locksmith route` and `rate-limit` | The operator. A switch writes the guard row in one transaction | The declared backends of a route, the bindings stashed for inactive backends, and per-agent and per-route request limits |
| Sealed credentials: `credential_secrets` | Three groups of admin routes seal a value under `LOCKSMITH_CREDENTIAL_SEALING_KEY`: the route and per-agent `credential` routes, the route backend `credential` route, and the OAuth consent client route, which stores a confidential client secret | Rotation inserts a new row and tombstones the old one. The credential-store sweeper tombstones unreferenced rows, then deletes them. `rekey-credentials` rewrites them offline | The sealed values. Routes and bindings hold only a `secret_ref` handle. OAuth sessions and consent attempts keep their own sealed columns under the OAuth key. Reads never return a value |
| OAuth sessions: `oauth_sessions`, `oauth_consent_attempts`, `oauth_consent_clients` | The operator, through `locksmith oauth` bootstrap, device login or the consent flow. The consent flow records its attempts. The operator's client route, `POST /admin/operator/tools/{name}/oauth/client`, records a client generation and retires the earlier one. A client generation points at its secret in `credential_secrets` | The refresh task, and an inline refresh on the proxy path. The operator revokes | Sealed access tokens, and refresh tokens where the flow has one, under `LOCKSMITH_OAUTH_SEALING_KEY`, the account id, the state of each consent attempt, and the client generations |
| Audit rows: `audit` | `AuditRepository::record` for most events: proxy, auth, admin and native lifecycle. The write probe records `database_writes_recovered`. Native dispatch inserts its rows in its own transaction with `insert_on` | The audit retention sweeper deletes rows older than the retention window. Nothing edits a row | What happened: the record of agent requests and admin writes |
| Audit JSONL mirror | The JSONL sink, after each committed audit row, including native dispatch rows | The sink rotates it daily and by size, and prunes old files | Nothing. It is a best-effort copy, and on a separate volume it survives losing the database |
| Operational logs: `operational_logs` | The operational-log emitter's drain task | Its own retention sweeper, separate from the audit one | Daemon events such as OAuth refresh degradations, route changes and credential-store problems. Secret-free by contract |
| Daemon log: stdout, or the file at `logging.file` | The daemon's JSON log lines. The file is opened for appending with mode `0640` (`src/telemetry.rs:63-76`, `:83-89`) | The operator. Nothing in Locksmith rotates or prunes it | Diagnostic messages, kept free of secrets by the rule in §8 |
| Write-health probe: `db_write_probe` | The daemon's probe task, every few seconds | Nothing else | Whether the database takes writes |
| Native MCP preparation: `native_observations`, `native_reviews`, `native_grant_sets`, `native_tool_grants` | `locksmithd` records an observation when an operator asks. The operator writes reviews and grants | The operator. Reviews can't be edited. Triggers delete observations and reviews when the route's destination changes. Grants are cleared when a binding changes or its agent is revoked | Which tools of a native MCP server were observed, reviewed and granted to which agent |
| Integration definitions: `integration_definitions` | The operator, through `locksmith integration` | Nothing. A trigger refuses updates and deletes | Immutable revisions of an integration definition |
| mTLS blocklist files | `locksmith mtls revoke` appends a serial | The operator. The daemon reloads each one on its listener's interval | Emergency revocation of client certificates, apart from the CRL. The file `listen.mtls` names covers agent certificates, and the one `listen.admin_https.mtls` names covers operator certificates |
| mTLS CRL caches: `mtls-crl-cache.pem` for the agent listener, `admin-mtls-crl-cache.pem` for admin HTTPS | Each listener's CRL refresh, beside the database file (`src/daemon.rs:1459-1460`) | The same refresh | Nothing. Each keeps its listener's last good CRL, so a restart survives a CA outage |
| Seed catalog | Maintainers, in `seed/catalog.yaml` | A release. The loader reads it at startup | The default routes. A removed entry never deletes a row |
| `skills/` | Maintainers, in the repository | A release. The files are compiled into the binary | The agent guidance that `/skill` serves |

## 6. Runtime view

This section follows seven flows, each from its first call to something a person or program can
observe. Agents drive 6.1, 6.6 and 6.7. Operators drive 6.2 and 6.3. The daemon starts 6.4's background
path and 6.5 on its own, and an operator reads the result afterwards. What matters most is 6.1, the
path where Locksmith injects a credential into a proxied HTTP request. A refusal before the forward
in 6.1 sends nothing upstream. Native MCP dispatch injects credentials too. It is not drawn here.
Neither are inspection, controlled OAuth consent, route backends and rate limits, although the 6.1
table lists their refusals. Integration definitions are not drawn either. See
[Not yet documented](#not-yet-documented).

### 6.1 An agent's proxied request

An agent calls `/api/<route>/<path>` with a bearer token or a client certificate. Locksmith answers
with the upstream's response or with one refusal. The order matters. Cheap local checks run first.
One database snapshot then decides whether the agent may use the route. Credentials are resolved
only after every authority check has passed. Reading the snapshot first means a revoked grant or a disabled
route takes effect on the next request.

```mermaid
sequenceDiagram
  autonumber
  actor A as Agent
  participant L as locksmithd agent listener
  participant D as SQLite database
  participant T as OAuth token endpoint
  participant U as Upstream
  A->>L: request to /api/route/path with its token or certificate
  L->>D: find the agent and verify its secret or certificate identity
  Note over L,A: 401 when the credential is not valid
  L->>L: read the write-health flag
  Note over L,A: 503 audit_unavailable while the database takes no writes
  L->>L: check the tool ACL carried by the identity
  L->>D: read agent, route, grant, selected account and policies in one snapshot
  Note over L,A: 401, 403, 404 or 503 when the snapshot does not admit the request
  L->>L: apply the route request policy, then the binding method policy
  L->>L: read the selected environment credential
  L->>L: take a rate-limit permit
  opt the binding names an OAuth session
    L->>T: refresh the access token if it is missing or near expiry, see 6.4
  end
  L->>D: unseal a stored credential, if the binding names one
  L->>L: read the 1Password cache, if the binding names a reference
  L->>L: check the path, read the body, inspect, rewrite a Codex request
  L->>U: forward with the credential injected, through the egress proxy on a proxied route
  U-->>L: response
  L->>D: write the audit row
  L-->>A: response, after the route's response controls and content inspection
```

The table lists each refusal that Locksmith's own code raises, in the order the code reaches
it. It gives the status and `code` the agent sees and the audit event that records it. An error from the upstream itself isn't a row here, and Locksmith doesn't wrap it in the envelope.
The last three response rows are not strictly ordered. After the content-type check, the body is
read as part of inspection, buffering or capping. A read failure, a size refusal or an inspection
refusal can therefore come first, depending on where the stream fails.

| Step | What is checked | Refusal: status and `code` | Audit event |
|---|---|---|---|
| Authenticate (`src/auth.rs:24-98`, `src/auth_v2/agent.rs:134-230`) | A bearer token against `agents`. Under `mtls` and `both`, a client certificate and its identity | 401 `invalid_credential` for a missing, malformed, unknown, revoked or wrong credential, and for no certificate under `mtls`, which the handshake already refuses (§5.2). 401 `expired` for an expired agent that presents a bearer token with the right secret. With a wrong secret it gets 401 `invalid_credential`. 500 `backend_error` when the lookup fails | `auth_failure`, `mtls_auth_failure` or `mtls_unknown_identity`, class security. None for no certificate under `mtls` |
| Write health (`src/proxy.rs:506-510`) | The flag that says whether the database takes writes | 503 `audit_unavailable` | None |
| Tool ACL (`src/proxy.rs:514-516`) | The allowlist and denylist carried by the identity | 403 `tool_not_allowed` | `authz_denied`, security, `details.reason` `in_denylist` or `not_in_allowlist` |
| Snapshot (`src/proxy/admission.rs:16-24`) | The single read of agent, route, grant, account and policies | 503 `credential_unresolved` when the read fails | `credential_unavailable`, `details.credential_cause` `account_binding_unavailable` |
| Route exists (`src/proxy/admission.rs:25-27`, `src/registrations/admission.rs:63-80`) | The snapshot holds an HTTP tool or model route of that name | 404 `tool_not_found` | `tool_not_found` |
| Agent still active (`src/proxy/admission.rs:28-39`) | The agent isn't revoked or expired when the snapshot is read. This catches a change after authentication. The certificate lookup skips revoked agents but doesn't check expiry, so an expired agent that authenticated by certificate is refused here | 401 `invalid_credential` | `authz_denied`, `details.reason` `agent_inactive_at_admission` |
| Grant (`src/proxy/admission.rs:40-44`) | The reviewed allowlist and denylist, as read in the snapshot | 403 `tool_not_allowed` | `authz_denied` |
| Route enabled (`src/proxy/admission.rs:45-49`) | The route isn't disabled | 404 `tool_not_found` | `tool_not_found` |
| Activation (`src/proxy/admission.rs:50-54`, `src/registrations/admission.rs:165-178`) | The stored route equals the one in the in-memory catalog | 503 `connection_not_active` | A denied row, `details.cause` `connection_not_active` |
| Selected account (`src/proxy/admission.rs:55-59`) | The agent has a binding for the route | 403 `tool_not_allowed` | `authz_denied`, `details.reason` `account_binding_missing` |
| Request policy (`src/proxy/policy.rs:20-30`) | Method and path against the route's rules | 403 `request_not_allowed`. 503 `request_policy_invalid` for a stored policy that no longer validates | `request_policy_denied`, security. For the 503, a denied row with `details.cause` |
| Method policy (`src/proxy/policy.rs:31-49`) | The upstream method named by the path against the binding's rules | 403 `method_not_allowed` | `method_policy_denied`, security |
| Broker route (`src/proxy/admission.rs:77-108`) | The route's key is usable and the broker's last health probe didn't fail | 503 `credential_unresolved`, or 503 `backend_unavailable` | `credential_unavailable`, or a denied row with `details.cause` `backend_unavailable` |
| Selected credential (`src/proxy/selection.rs:32-81`, `:119-142`) | The binding's selection can be applied. A named environment variable is set and not empty. An OAuth selection has usable metadata and a label. A controlled-consent or bare broker selection isn't usable on an HTTP route | 503 `credential_unresolved` | `credential_unavailable`, `details.credential_cause` `selected_credential_unavailable` |
| Rate limit (`src/proxy/limit.rs:17-26`) | The agent's request and concurrency limits for the route | 429 `rate_limited`, with `Retry-After` | `rate_limited`, security, at most one row a minute per agent, route and kind |
| OAuth session (`src/proxy.rs:544-563`, `src/proxy/oauth.rs:26-211`) | The session exists, isn't pending or degraded, and refreshes when due | 503 with an `oauth_` code: `oauth_sealing_key_unset`, `oauth_session_missing`, `oauth_session_read_failed`, `oauth_reconnect_required`, `oauth_refresh_failed`, `oauth_session_empty`, `oauth_selection_unavailable` or `oauth_shutting_down`. 503 with an egress code when the token call has no usable egress | `oauth_unavailable`, with the cause in `details.oauth_cause`. For the egress codes, `egress_unenforced` or `upstream_client_unavailable`, security |
| Stored or 1Password credential (`src/proxy.rs:571-640`) | The sealed value unseals, or the `op://` cache holds the reference | 503 `credential_unresolved` | `credential_unavailable`, with the cause in `details.credential_cause` |
| Path (`src/proxy.rs:655-658`) | The URL stays inside the route's base path | 400 `upstream_path_escape`, or 400 `path_too_long` | The same name |
| Body (`src/proxy.rs:685-701`) | The body fits the route's `body_limit_bytes` and can be read | 400 `bad_request`. On a Codex `/responses` request over the limit, 413 `codex_body_too_large` | `request_body_read_error`, or `codex_body_too_large` |
| Inspection (`src/proxy.rs:703-709`) | Only when the route has an inspection policy | 403 `inspection_blocked` | An inspection row, security |
| Client (`src/proxy.rs:730-742`) | A client exists for the route's egress mode | 503 `egress_proxy_unconfigured` or `upstream_client_unavailable` | `egress_unenforced` or `upstream_client_unavailable`, security |
| Upstream call (`src/proxy.rs:744-757`) | The upstream answers in time | 504 `timeout`, or 502 `upstream_error` | `timeout` or `upstream_error`, decision `error` |
| Response type (`src/proxy.rs:1117-1128`) | The route's content-type allowlist, when it has one | 502 `response_content_type_disallowed` | The same name |
| Response inspection (`src/proxy/inspect.rs:215-236`, `:326`, `:372`, `:404`) | Only when the route has an inspection policy | 502 `inspection_blocked` | An inspection row, security |
| Response size (`src/proxy.rs:2520-2545`, `:1341-1392`) | The route's size cap. A route with redaction patterns buffers the response, and one over the cap is refused. Any other response is cut at the cap. An inspected event stream, or a body too large to scan, that goes on to redaction is also refused over 64 MiB, cap or not (`src/proxy.rs:1196-1213`) | 502 `response_size_exceeded` for a buffered response | `response_size_exceeded`, with `details.flow` `non_streaming`, or `streaming` for a cut |
| Response body (`src/proxy.rs:2499-2518`) | The body can be read from the upstream | 502 `upstream_error` | `upstream_body_read_error`, decision `error` |

On a route with response controls, a redirect status comes back with its rewritten headers and no
body. None of the response rows apply to it (`src/proxy.rs:1101-1116`). When the upstream answers
and no response refusal applies, Locksmith returns its status and body to the agent. Redaction can replace
matches in the body, and a streaming size cap can cut it. The headers come back without the hop-by-hop ones. When the request's `Host` header is a
plain authority, a `Location` or `Link` value that points at the upstream is rewritten to the agent's `/api/<route>` address
(`src/proxy.rs:1095-1099`, `:1311-1335`, `src/proxy/upstream_urls.rs:130-164`). It writes a `proxy_request` audit row of class proxy. The row's `status` is the upstream's status, and its
`decision` is `allowed`, or `error` for a 5xx. Its `details` name the credential mode
(`auth_mode`), where the credential came from (`auth_source`), and for OAuth the session id and
label. They never hold a credential (`src/proxy.rs:2305-2332`, `src/proxy.rs:2340-2364`). A response with
redaction matches also records a `response_redaction` row.

Two policies narrow a request after the grant and before any credential is read. Each can only
refuse. The request policy runs first, so the audit row says which one refused.

- **The route's request policy.** A route can carry `allow` and `deny` rules. A rule is a set of
  HTTP methods and a path pattern of literal segments, `*` for one segment and a final `**` for
  the rest. A request passes only if an allow rule matches and no deny rule does. The policy belongs to
  the route, so it covers every agent the route admits, including bindings added later. It is judged
  against the raw path, still percent-encoded. A method-override header, a path that isn't canonical, or a
  URL that would send other than the matched path is refused (`src/proxy/policy.rs:57-81`). See
  [ADR-0006](adr/0006-route-request-policy.md).
- **The binding's method policy.** A binding can carry `allow` and `deny` lists of upstream methods.
  It suits APIs that name the method in the path, such as `chat.postMessage` on Slack. The method is the
  path after `/api/<route>/`, and it must be one literal segment. Deny wins. A method must also
  match an allow rule (`src/method_policy.rs:29-34`). See [ADR-0001](adr/0001-binding-method-policy.md).

### 6.2 Startup

An operator, or the service manager, starts `locksmithd`. The daemon builds everything before it
serves anything. It binds the ports of the agent, admin and bootstrap-only listeners first, and only
then spawns their serving tasks (`src/daemon.rs:497`). The OAuth consent callback listener is the
exception. It binds, loads its certificate and starts serving in one step, after the other binds
(`src/daemon.rs:699-706`). A taken port, a bad config, or a bad bootstrap-only or callback certificate
stops the start with nothing else serving. The admin HTTPS and agent-mTLS server certificates load when
their tasks start. A bad one stops the daemon through the early-exit path, after the other listeners have
begun serving (`src/daemon.rs:730-741`). The agent mTLS listener's certificate and key paths, and its
CA file, are checked earlier, when its serve future is built (`src/daemon.rs:509-524`). The order below is the order in the code.

```mermaid
sequenceDiagram
  autonumber
  actor O as Operator or service manager
  participant M as locksmithd main
  participant F as Config and key files
  participant D as SQLite database
  participant X as op CLI
  participant L as Listeners
  O->>M: start with --config
  M->>M: mark the process non-dumpable, start logging
  M->>F: read the YAML config
  Note over M,O: exit 1 when the config is invalid
  M->>M: refuse a config with no admin socket, database path or operators file
  M->>D: take the state lock beside the database
  Note over M,O: refused when another daemon owns the database
  M->>L: bind the agent TCP port
  M->>F: resolve credentials of legacy config.tools entries
  M->>D: open the database and apply the embedded migrations
  M->>D: load the seed catalog, then the config.tools entries
  M->>F: open the audit JSONL file and load the operators file
  M->>D: build the catalog from the routes table
  M->>M: read the two sealing keys from the environment
  M->>X: read each op:// reference in use
  M->>D: load the rate limits
  M->>D: probe a write, then start the probe and the sweepers
  M->>F: for the agent listener's mtls or both, load its CA bundle, blocklist and CRL
  M->>L: bind the admin socket, then admin HTTPS if enabled
  M->>F: for admin HTTPS mtls or both, load its CA bundle, blocklist and CRL
  M->>L: bind bootstrap-only if enabled
  M->>L: bind the consent callback listener, if configured
  M->>L: serve all listeners, then start the OAuth refresh task
  O->>M: SIGTERM or SIGINT
  M->>L: stop accepting, drain for the drain window
```

| Step | What happens | If it fails |
|---|---|---|
| Process and config (`src/main.rs:24-56`, `src/process_hardening.rs:1-24`) | On Linux the process marks itself non-dumpable, so the kernel refuses ptrace and `/proc` reads by a process of the same user without `CAP_SYS_PTRACE`. Programs the daemon starts get a minimal environment, with no sealing key (`src/process_hardening.rs:26-69`). Logging starts, then the config file loads, `logging.file` applies, and the shutdown coordinator installs its signal handlers | Exit 1 with a message. Any later startup error also exits 1 |
| Substrate check and lock (`src/daemon.rs:73-103`) | The daemon refuses a config without `listen.admin_socket`, `database.path` and `operator_credentials_path`. It then takes a lock file named `<db>.daemon.lock` | Exit 1. A second daemon on one database is refused |
| Agent port (`src/daemon.rs:175-200`) | It warns about a leftover `inbound_auth.token`, which is ignored. Then it binds the agent TCP port and records the port actually bound | Exit non-zero |
| Legacy tools (`src/daemon.rs:216-229`) | It resolves the credentials of any `config.tools` entries from the environment or sealed files | A tool whose credential doesn't resolve stays inactive. The daemon still starts |
| Database (`src/daemon.rs:1040-1046`) | It creates the database directory, opens the SQLite pool and applies the embedded migrations | Exit 1 with `database: <error>`, or `io: <error>` when the directory can't be created |
| Seed and bootstrap (`src/daemon.rs:1063-1099`) | The seed catalog loads from `LOCKSMITH_SEED_PATH`, default `/etc/locksmith/seed/catalog.yaml`. Then the legacy `config.tools` entries move into the routes table | A missing catalog file is fine. An unreadable or unparseable catalog, a native MCP entry that points at the daemon's own listener, an invalid entry in a catalog being applied, or a write error in either step exits 1 |
| Audit and operators (`src/daemon.rs:1101-1166`) | It opens the optional audit JSONL file, starts the operational-log emitter, and builds the agent and operator authenticators from the database and the operators file | A bad JSONL path or operators file exits non-zero |
| Catalog (`src/daemon.rs:1168-1184`) | It builds the in-memory catalog from the routes table and reads the environment variables that routes name into the credential map | A catalog that won't load exits non-zero |
| Sealing keys and OAuth (`src/daemon.rs:1186-1269`) | It reads `LOCKSMITH_CREDENTIAL_SEALING_KEY` and `LOCKSMITH_OAUTH_SEALING_KEY`. With the OAuth key it builds the OAuth runtime and, if configured, the consent runtime | A malformed key exits non-zero, and so does consent without the OAuth key. An unset key switches that custody domain off |
| `op://` references (`src/daemon.rs:1271-1290`) | It resolves every `op://` reference in use, before traffic starts | A reference that can't be read is logged and left out. The daemon still starts |
| Native authority and limits (`src/daemon.rs:1292-1329`) | It builds the native MCP authority and loads the rate limits from the database | Exit non-zero |
| Write probe and sweepers (`src/daemon.rs:299-357`) | One write probe runs, then the probe task starts, then the audit, operational-log and credential-store sweepers. The last runs only with the credential sealing key | A failed probe doesn't stop the start. The daemon starts with the write-health flag set (6.5) |
| Client certificates (`src/daemon.rs:369-418`, `src/daemon.rs:1443-1467`, `src/mtls/revocation.rs:132-178`) | For the agent listener's `mtls` and `both`, it loads the CA bundle, then the blocklist and the CRL, then opens a second database pool. A missing blocklist file starts empty. A CRL that can't be fetched, with no valid cached copy, is logged as an error and the start goes on, with the log saying clients are refused until a CRL is applied | Exit non-zero for an unreadable CA bundle, an invalid CA or CRL trust store, a missing `listen.mtls` block or `database.path`, or a failed pool open |
| Native runtime and router (`src/daemon.rs:430-495`) | It logs `config_loaded`, starts the native session runtime and the broker health prober, and builds the agent router | Nothing here fails the start |
| Remaining binds (`src/daemon.rs:541-690`) | It binds the admin socket, then admin HTTPS when enabled. For admin HTTPS under `mtls` and `both`, it then loads the operator CA bundle, blocklist and CRL. These load as for the agent listener, with the cache `admin-mtls-crl-cache.pem`. Then it binds the bootstrap-only listener when enabled, and loads its certificate | Exit non-zero. A taken port or a bad bootstrap-only certificate fails here. So does, for admin HTTPS under `mtls` and `both`, an unreadable CA bundle or an invalid CA or CRL trust store. A missing `admin_https.mtls` block or `database.path` fails too |
| Consent callback (`src/daemon.rs:699-706`, `src/oauth/consent/server.rs:30-59`) | When `oauth_consent` is configured, it binds the callback port, loads its certificate and starts serving, last of the binds | Exit non-zero with `callback_bind_failed` or `callback_tls_failed` |
| Serve (`src/daemon.rs:708-741`, `src/admin/https.rs:95`, `src/agent_listener.rs:92-93`) | It spawns every listener, reports the bound addresses, then starts the OAuth refresh task when the OAuth key is set. Admin HTTPS and agent-mTLS load their server certificates as they start | A listener that stops before shutdown stops the daemon with exit 1 |
| Shutdown (`src/daemon.rs:727-840`, `src/shutdown.rs:21`) | On SIGTERM or SIGINT the listeners stop accepting and drain for `shutdown.drain_window_seconds`, 30 by default. Past the window, the daemon closes them and finishes bounded cleanup | Exit non-zero if a listener failed or native cleanup was incomplete |

### 6.3 An operator write taking effect live

An operator changes a route, a binding or a credential with the `locksmith` CLI. The CLI sends the
change to the admin API, and the daemon applies it to the database. Most writes need nothing else:
admission reads the database on every request, so the next request already sees the change. Route
writes also change the in-memory catalog, and two kinds of writes touch the 1Password cache. The
diagram follows a route write, then a credential write on a route that names a Slack workspace.

```mermaid
sequenceDiagram
  autonumber
  actor O as Operator
  participant C as locksmith CLI
  participant L as locksmithd admin API
  participant D as SQLite database
  participant S as Slack auth.test
  O->>C: tool put, then tool set-key
  C->>L: PUT /admin/operator/tools/name with the operator token
  Note over L,C: 401 when the operator credential is not valid
  L->>D: validate and upsert the route
  L->>D: reload every route into the in-memory catalog
  L->>L: resync the 1Password cache from the catalog and the bindings
  L-->>C: 200 with the route, activation active
  C->>L: PUT /admin/operator/tools/name/credential with the value
  L->>S: check the token and the workspace id, if the route names a workspace
  Note over L,C: 400 or 502, and nothing is stored
  L->>D: seal the value, store it, attach it to the route
  L->>L: reload the catalog and resync the 1Password cache
  L-->>C: 200 with secret_ref and set_at
```

| Step | What happens |
|---|---|
| Authenticate (`src/admin/uds.rs:410`) | The operator middleware checks the operator token against the operators file. Over admin HTTPS with `mtls` or `both` it can map a certificate to an operator instead, once the certificate passes the listener's blocklist and CRL. |
| Write (`src/registrations/api.rs:524-720`) | The handler validates the body, keeps the route's kind, and upserts the row. A `PUT` always marks the route operator-owned, so the seed loader leaves it alone later. |
| Refresh (`src/registrations/api.rs:382-433`) | It rebuilds the catalog from the database, merges environment credentials into the credential map, publishes the catalog in one swap, and resyncs the 1Password cache (`src/secret/op_resolver.rs:232-258`). |
| Effect | The catalog swap makes the route `active`. Until then admission sees the stored row differ from the catalog and refuses with 503 `connection_not_active` (6.1). |
| Failed refresh (`src/registrations/api.rs:468-476`) | The row stays saved. The API answers 503 `connection_activation_failed` with `saved: true`. Admission keeps refusing the changed route with 503 `connection_not_active` until a later write or a restart reloads the catalog. |
| Workspace check (`src/registrations/slack_workspace.rs:44-132`, [ADR-0002](adr/0002-slack-workspace-ingestion.md)) | A route with `metadata.slack_team_id` sends the new token to `auth.test` first. A different workspace is a 400 `slack_workspace_mismatch`. Any other failure is a 502 `slack_workspace_check_failed`. The call waits 5 seconds and reads at most 16 KiB. It uses the route's egress and CA. |
| Credential write (`src/registrations/api.rs:824-900`, `src/admin/stored_credential.rs:45-115`) | Only after that check does Locksmith seal the value under `LOCKSMITH_CREDENTIAL_SEALING_KEY`, store it in `credential_secrets`, and attach its handle to the route or binding. A refusal keeps the previous credential. |
| Record (`src/registrations/api.rs:727-730`, `:760`) | After a successful refresh, a route write adds a `registration_created`, `registration_updated` or `registration_deleted` row to the operational log. A per-agent credential write adds an `agent_credential_set` audit row, with the previous binding and no value. |

A change to the YAML config, the operators file or a TLS file isn't a live write. It needs a restart
(§2).

### 6.4 OAuth token refresh

An OAuth route has a session per account label, holding a sealed access token and refresh token.
Two paths keep the access token fresh. A background task refreshes sessions ahead of expiry. A
request refreshes one inline when it finds the token missing or about to expire. Both take the same
lock for the route and label, so they can't race.

```mermaid
sequenceDiagram
  autonumber
  participant B as Refresh task
  participant P as Proxy request
  participant K as Per-session lock
  participant D as SQLite database
  participant T as OAuth token endpoint
  loop every 30 seconds
    B->>D: list sessions that expire within 5 minutes
  end
  B->>K: take the lock for the route and label
  P->>K: wait for the same lock if a request needs a token
  K->>D: read the session and check it is still due
  K->>D: commit a pending claim before any network call
  K->>T: POST grant_type refresh_token through the route's egress
  alt tokens returned
    K->>D: seal and commit the new pair, clear the claim
  else the call or the commit fails
    K->>D: degrade the session if no claim was made, else leave it pending
  end
```

| Step | What happens |
|---|---|
| Tick (`src/oauth/refresh.rs:67`, `:76`, `src/oauth/refresh/background.rs:85-100`) | Every 30 seconds the task lists sessions whose access token expires within 300 seconds, that aren't degraded or pending. Only sessions of kind `legacy` are listed (`src/oauth/session/read.rs:25-47`). The other kinds belong to controlled consent; see [Not yet documented](#not-yet-documented). |
| Skip (`src/oauth/refresh/background.rs:102-189`) | The task skips a session when its route is gone or disabled, when the route has no usable egress, or when no account binding selects it. A skip for missing egress is logged at once, then once a day while it lasts. The task also skips a session when the bindings conflict, or when it is no longer due on a second read. |
| Inline (`src/proxy/oauth.rs:26-80`, `:144-150`) | A request refreshes inline when the access token is missing or expires within 60 seconds. It first checks that the bindings agree on the session's metadata. |
| Claim (`src/oauth/refresh/exchange.rs:20-40`, `src/oauth/session/begin_refresh.sql`) | The refresh commits `refresh_pending` and a new token version before it calls the token endpoint. A failure after this point may have rotated the token at the provider, so custody is uncertain. |
| Exchange (`src/oauth/refresh/exchange.rs:44-93`, `src/oauth/session/update.sql:1-9`) | It posts `grant_type=refresh_token` with the refresh token and client id, through the route's egress. A refresh token in the answer replaces the old one, and a success clears the pending claim and the degraded mark. A missing `expires_in` counts as 3600 seconds. |
| Failure (`src/oauth/refresh/failure.rs:8-50`) | Before the claim, the session is marked degraded. After it, the session stays pending. Each mark writes a warning to the operational log. If neither can be committed, only the daemon log says so. The request that triggered the refresh gets 503 `oauth_refresh_failed`. |
| Afterwards (`src/proxy/oauth.rs:110-130`) | A pending session answers 503 `oauth_reconnect_required`, and a degraded one 503 `oauth_refresh_failed`. Neither refreshes again. The operator revokes the session locally and bootstraps it afresh ([OAuth recovery](operator/oauth-recovery.md)). |

[ADR-oauth-credentials](adr/oauth-credentials.md) records why the claim comes first and why a
failure stops the session. At shutdown, the daemon cancels owned refresh futures and waits for them
(`src/oauth/refresh/owner.rs:19-50`).

### 6.5 The database stops taking writes

Locksmith won't proxy a request once it knows it can't record it. It keeps one shared flag that says whether the
database takes writes. A request that arrives after the disk fails but before the flag is set can still go out unrecorded. Nobody has to be present: a probe notices the failure, the flag turns the
proxy and `/readyz` off, and the same probe notices the recovery. An operator reads the result from
`/readyz` and the log.

```mermaid
sequenceDiagram
  autonumber
  participant P as Write probe, every 2 seconds
  participant H as Write-health flag
  participant D as SQLite database
  participant R as Proxy and readyz
  actor A as Agent
  P->>D: rewrite the one row of db_write_probe
  D-->>P: write fails or takes over 5 seconds
  P->>H: set the flag and log one ERROR line
  A->>R: request to an api route
  R->>H: read the flag
  R-->>A: 503 audit_unavailable, nothing sent upstream
  P->>D: insert a database_writes_recovered audit row
  D-->>P: the insert succeeds
  P->>H: clear the flag, because the write began after the failure
  A->>R: next request
  R-->>A: proxied as usual
```

| Step | What happens |
|---|---|
| Probe (`src/repo/write_health.rs:97-153`) | A task writes every 2 seconds, with a 5 second timeout. While the flag is clear it rewrites one row of `db_write_probe`. While it is set it inserts an audit row instead (`src/repo/audit.rs:137-160`). |
| Set (`src/repo/write_health.rs:63-73`) | A failed probe sets the flag. So does a failed audit insert through `AuditRepository::record` (`src/repo/audit.rs:176-189`), which every proxied request uses. |
| Clear (`src/repo/write_health.rs:77-93`) | Only a write that began after the latest failure, and succeeded, clears the flag. A write that began earlier proves nothing about the file now. |
| Refuse (`src/proxy.rs:506-510`, `src/app.rs:563-584`) | While the flag is set, `/readyz` answers 503 `not_ready` with reason `database_unwritable`, and `/api/*` answers 503 `audit_unavailable`. `/livez` stays 200, because a restart doesn't fix a filesystem. |
| Not gated (`src/native_authority/dispatch_audit.rs:21-32`) | Only the proxy and `/readyz` read the flag (`src/proxy.rs:507`, `src/app.rs:571`). `/mcp/<connection>` never does. A native tool call commits its own `mcp_admitted` row first and refuses if that commit fails. |
| Window | A request already past the check when the database fails can still go upstream, and its row is lost. The window ends when the failure is recorded. |
| At startup (`src/daemon.rs:299-313`) | A daemon whose first probe fails starts with the flag set and clears it by itself. If opening or migrating fails, it exits (6.2). |

`/readyz` has a second failure, 503 `tool_credentials_unresolved`, for a legacy `config.tools` entry
whose credential didn't resolve (`src/app.rs:585-607`). [ADR-fail-closed-on-audit-write-health](adr/fail-closed-on-audit-write-health.md)
records the decision and its costs.

### 6.6 Agent enrollment

A new agent enrolls with a bootstrap token, and needs no operator credential. The operator
mints the token and hands it to the agent out of band. The agent exchanges it for its own bearer
token, which is shown once. The token's scope is the agent's grant. Enrollment selects no account
for it, so the operator still binds an account on each route.

```mermaid
sequenceDiagram
  autonumber
  actor O as Operator
  actor A as New agent
  participant L as Admin API or bootstrap-only listener
  participant D as SQLite database
  O->>L: POST /admin/operator/bootstrap_tokens with a scope
  L->>D: store the token hash and its scope
  L-->>O: the bootstrap token, shown once
  O-->>A: the bootstrap token, out of band
  A->>L: POST /admin/agent/register with the token and a name
  L->>D: verify the token and read its scope
  L->>D: create the agent with the scope as its reviewed allowlist
  L->>D: consume the token
  Note over L,A: 401 invalid_credential, 409 agent_name_conflict
  L-->>A: public id, bearer token and allowlist
  A->>L: later calls with the bearer token
```

| Step | What happens |
|---|---|
| Mint (`src/admin/service.rs:828-870`, `src/admin/uds.rs:717-726`) | An operator mints a token with a tool allowlist, an optional expiry and a single-use flag. The operator audit row is `bootstrap_mint`. |
| Reach (`src/admin/uds.rs:235-242`, `src/admin/bootstrap_listener.rs:40-47`) | The agent calls `register` on the admin socket or admin HTTPS. Where the agent listener needs client certificates, it calls the bootstrap-only listener, which serves only `register`. The token is the credential on all three. Admin HTTPS under `mtls` also needs a client certificate at the handshake (§5.1). |
| Verify and create (`src/admin/service.rs:418-470`) | The service checks the token's namespace, hash and scope, creates the agent with that scope as its reviewed allowlist, then consumes the token. If the consume fails or the scope changed in between, it revokes the new agent and returns an error. |
| Refuse (`src/admin/uds.rs:481-482`, `src/admin/bootstrap_listener.rs:59-70`) | On any of the three, a bad, used, revoked or expired token is 401 `invalid_credential`, and a taken name is 409 `agent_name_conflict`. |
| Audit (`src/admin/service.rs:364-416`) | A success writes `agent_register` with auth method `bootstrap`. A refused reuse of a used or revoked token writes `bootstrap_reuse_attempt`, class security. |
| Afterwards | The agent calls `/skill` for its guidance and `/tools` for its routes (6.7). An agent that will use a certificate needs the operator to set its certificate identity ([mTLS onboarding](operator/runbooks/mtls-onboarding.md)). |

### 6.7 Discovery and agent guidance

An agent learns what it may call, and how, from four read-only routes. `/tools` and `/models` list
the routes the agent may use now. `/skill` returns guidance, and `/skill/<name>` returns one
service's guidance. None of them contacts an upstream or reads a credential. What matters most is
that one source feeds all of them. The `skills/` directory is compiled into the binary, and one
resolver decides which service a route fronts.

```mermaid
sequenceDiagram
  autonumber
  actor A as Agent
  participant L as locksmithd agent listener
  participant D as SQLite database
  participant S as Embedded skills
  A->>L: GET /tools or /models with its token
  L->>D: read the admission snapshot for every route
  L->>L: keep routes that are active, granted and of the asked kind
  L-->>A: name, path, service, skill path, request policy
  A->>L: GET /skill, with or without a token
  alt no Authorization header
    L->>S: take the generic skill
    L-->>A: same text for everyone, cacheable
  else a header is present and the caller authenticates
    L->>D: read both listings for this agent
    L->>S: take the generic skill and the service skills in use
    L-->>A: personalized text, never cached
  end
  A->>L: GET /skill/locksmith-github
  L->>S: take one embedded skill
  L-->>A: the same bytes for every caller
```

| Surface | What it does |
|---|---|
| `/tools`, `/models` (`src/app.rs:703-727`, `src/registrations/api.rs:39-105`) | The agent must authenticate. Locksmith reads the admission snapshot and keeps a route when the agent is active, the grant holds, the route has the asked kind and its stored row equals the catalog (`src/registrations/admission.rs:179-192`). `/tools` also lists native MCP routes. A route whose stored request policy is invalid is left out. If the read fails, the answer is an empty list and an error in the log. |
| Entry fields (`src/registrations/api.rs:63-101`) | Each entry has `name`, `type`, `path`, `description`, `activation`, `account_selected` and `credential_readiness`. It adds `service` and `skill` when the route resolves to a service, `http_service` when the route's metadata projects one, `request_policy` when the route has one, and protocol fields on a native MCP route. `credential_readiness` is always `not_checked`: discovery never says whether the account's source is healthy. |
| Service resolver (`src/registrations/service.rs:89-110`) | An explicit `metadata.service` wins. Otherwise the upstream host decides: `api.github.com`, `slack.com`, `files.slack.com` or `api.linear.app`, over http or https, with no port other than the scheme's default. Then a Codex profile gives `codex`. Native MCP routes never resolve, and a stored value outside the four resolves to none, with no inference. A `metadata.service` outside the four values is refused when the route is written (400 `invalid_metadata`, `src/registrations/service.rs:111-125`). |
| `/skill` (`src/app.rs:632-662`, `src/skill.rs:63-83`) | Without an `Authorization` header it returns the generic skill, `public, max-age=86400`. With one, the listener's authentication runs. A bad bearer token on a request without a client certificate is 401, never a downgrade. A presented client certificate decides, and the token isn't read. A certificate with no header gets the generic skill (`src/auth.rs:37-52`, `:61-81`). A valid token gets the generic skill plus a generated section that lists the agent's routes and inlines each reachable service skill once, `private, no-cache, no-store`. |
| `/skill/<name>` (`src/app.rs:669-684`, `src/skill.rs:46-54`) | It returns one embedded skill, `locksmith` or a service skill, with the same bytes for every caller, `public, max-age=86400`. Any other name is 404 `not_found`. |
| Source (`src/skill.rs:10-41`) | The skills are the files under `skills/`. `include_str!` embeds them at build time, so each binary serves its own version's text, and a unit test fails until a new skill directory has its row. |

The operator's only part is `metadata.service`, for a host the resolver doesn't infer, such as a
GitHub Enterprise server. [ADR-0007](adr/0007-agent-guidance-and-service-skills.md) records the
decision, its costs and its alternatives.

## 7. Deployment view

Locksmith runs as one daemon process on one host or in one container, with its state on local disk.
This section covers where the process runs and which files and keys it needs. It also covers how a
release reaches a host, and how an upgrade or a move of state goes. What matters most is that the
state is one database, two sealing keys and the matching config files. The keys travel separately from
the database.

```mermaid
flowchart LR
  agent["Agent<br/>[Software System, external]"]
  op(["Operator<br/>[Person]"])
  subgraph host["Host or Incus system container, one per instance"]
    subgraph unit["systemd service locksmith, user locksmith"]
      daemon["locksmithd<br/>[Container: Rust binary]"]
    end
    cli["locksmith CLI<br/>[Container: Rust binary]"]
    cfg["Config files<br/>[Container: YAML and PEM files]<br/>config.yaml, operators.yaml, seed catalog, TLS and CA files"]
    state[("State directory<br/>[Container: SQLite and files]<br/>locksmith.db, locksmith.db.daemon.lock, CRL caches")]
    logs["Log directory<br/>[Container: files]<br/>audit JSONL mirror, logging.file"]
    run["Runtime directory<br/>[Container: Unix socket]<br/>admin.sock"]
    env["Process environment<br/>[Container: environment variables]<br/>both sealing keys, upstream env credentials. Edge packaging loads an environment file"]
  end
  up["Upstream services<br/>[Software System, external]"]
  agent -- "TCP 9200, TLS with mtls" --> daemon
  op -- "runs commands" --> cli
  cli -- "unix socket, or admin HTTPS on 9201" --> daemon
  daemon -- "reads at start" --> cfg
  daemon -- "reads and writes" --> state
  daemon -- "appends" --> logs
  daemon -- "listens on" --> run
  env -- "supplies at start" --> daemon
  daemon -- "forwards, direct or through an egress proxy" --> up
```

The unit gives the process an unprivileged user, a read-only file system except the state, log and
runtime directories, no capabilities and a syscall filter. Edge packaging runs the daemon as a
hardened systemd service inside an Incus system container.

| Part | Where and how |
|---|---|
| Binaries | Two programs from one crate, `locksmithd` and `locksmith`. Build them with the tested recipe, Rust 1.94.0 with `AWS_LC_SYS_USE_SYSTEM=0` and `--locked` ([build identity](development/build-identity.md#build-with-the-tested-recipe)). `--build-info` prints each binary's version and source revision, and the daemon's `/version` reports the same. |
| Service unit (`dist/systemd/locksmith.service.template:18-100`) | A hardened template: `User=locksmith`, `UMask=0027`, `ProtectSystem=strict` with write access only to `/var/lib/locksmith`, `/var/log/locksmith` and `/run/locksmith`, `NoNewPrivileges=yes`, an empty capability set, a system-call filter, `MemoryDenyWriteExecute=yes`, `Restart=on-failure` and a 60 second stop timeout. Remove a directive only with a reason. |
| Config (`src/main.rs:16`, `config.example.yaml:4-12`) | The daemon reads `/etc/locksmith/config.yaml` unless `--config` says otherwise. The example sets the agent listener to `127.0.0.1:9200`, the admin socket to `/run/locksmith/admin.sock`, the database to `/var/lib/locksmith/locksmith.db` and the operators file to `/etc/locksmith/operators.yaml`. |
| Other listeners (`src/config.rs:393-434`, `:299-318`) | Admin HTTPS defaults to `127.0.0.1:9201` and the bootstrap-only listener to `127.0.0.1:9202`. Both are off until enabled, and both need a certificate and key. |
| Seed catalog (`src/registrations/seed_loader.rs:35`) | The loader reads `/etc/locksmith/seed/catalog.yaml`, or the path in `LOCKSMITH_SEED_PATH`, when the daemon starts. |
| Sealing keys | `LOCKSMITH_CREDENTIAL_SEALING_KEY` and `LOCKSMITH_OAUTH_SEALING_KEY`, supplied through the process environment, never the command line or the YAML. A missing key switches that custody domain off. See [sealed-state recovery](operator/sealed-state-recovery.md). |
| State | One SQLite database in WAL mode, the lock file `<db>.daemon.lock`, and the CRL caches `mtls-crl-cache.pem` and `admin-mtls-crl-cache.pem` beside the database, for the listeners that set a `crl_url`. The optional audit JSONL file and `logging.file` go where the config says, for example under `/var/log/locksmith`, which the unit leaves writable (`dist/systemd/locksmith.service.template:57-59`). One daemon owns a database: a second one is refused at startup (`src/daemon/state_lock.rs:27-39`). |
| Edge packaging ([edge packaging](operator/edge-packaging.md), `dist/edge/`) | An operator describes instances in a site file. `incus.py` prints a script that creates stopped containers with a state volume, and `render.py` writes inactive unit files, an ingress filter and a state guard into a new directory. Nothing it produces starts a service. An optional classifier sidecar runs in the same container, as the same user, behind a Unix socket. |

How a release reaches a host:

- **Source.** Work lands on `main` by fast-forward after local checks, with no pull request. An
  optional `release/<major>.<minor>` branch holds a version that needs stabilizing while `main`
  moves on ([branching](development/branching.md)).
- **Gate.** `scripts/release-gate.py` runs the release-mode QA gate on binaries built from the
  commit, and checks that they name that commit and are clean.
- **Build.** `scripts/release-local.py` builds both programs from a fresh clone of one commit for
  linux-amd64, linux-arm64 and darwin-arm64. It smoke-tests each pair and checks it against
  `SHA256SUMS`.
- **Assets.** The run writes nine files: the six binaries, `THIRD-PARTY-NOTICES.txt`, `SHA256SUMS`
  and `validation.json`, which records each build's platform, compiler and result without host names.
- **Publish.** The release is an annotated tag `v<version>` plus a GitHub release made from those
  assets. Publishing follows the owner's authorization; the build itself doesn't publish.
- **Check.** After publishing, the publisher downloads the assets again and checks them with
  `shasum -a 256 -c` and `scripts/verify-build.py`.
- **Install.** The operator checks the download against `SHA256SUMS` and puts the binaries where the
  unit's `ExecStart` names them. A component that holds an environment file wants its binary
  root-owned and execute-only
  ([edge packaging](operator/edge-packaging.md#3-render-and-install-the-definitions)).

An upgrade replaces the binaries and restarts the service. The new daemon applies pending
migrations at startup (`src/migrations.rs:55`). They are forward-only, so the way back to an older
release is a restored backup and the matching binary (§5.2). The stop sends SIGTERM, and the daemon
drains for its drain window. The unit's 60 second timeout is the backstop. The two offline commands that open the database,
`migrate-bindings` and `rekey-credentials`, must be run with the daemon stopped
([migrating account bindings](concepts/migrating-account-bindings.md)).

Moving state to another host takes a SQLite backup, made with `.backup` so it holds the write-ahead
log. It also takes both sealing keys and the matching config, operators file, TLS files and trust
roots. The recovery page has the source daemon stopped while the set is collected. The database alone
can't recover sealed values, and the keys must not travel beside it ([day-two operations](guide/08-operate.md#back-up),
[sealed-state recovery](operator/sealed-state-recovery.md)).

## 8. Crosscutting concepts

These nine rules cut across more than one container, so no single section owns them. Most of
them serve the first quality goal in §1.2: a credential an agent can read costs far more than a
request that is refused. Secrets discipline matters most, because the other rules either protect it
or keep its limits visible. Each paragraph gives the rule, the reason for it and where the code
holds it. A rule that has an ADR names it. The rest are listed in
[Not yet documented](#not-yet-documented).

**Secrets discipline.** A credential value lives in a `secrecy::SecretString`. The type zeroizes its
memory when dropped and shows nothing in debug output. Code exposes the value only where it uses it, and many modules do.
For example, the proxy does so while it builds the upstream request (`src/proxy.rs:936-1014`). The stored-credential
route does so for the instant before it seals the value (`src/registrations/api.rs:881-884`). The value
never goes into a log field, an error message, a response, an audit row or an operational-log record.
The admin API answers a stored write with a `secret_ref` handle, never the value
(`src/registrations/api.rs:916`, `src/admin/stored_credential.rs:220`). A failed read of an account
selection is reduced to a class before it reaches the audit row or the wire. A corrupt
selection can hold credential bytes (`src/proxy/selection.rs:22-24`). Where a hit must be recorded, the
record holds a hash. Response redaction stores the pattern id, a count and a SHA-256 hash, and
inspection stores a hash too (`src/response_controls.rs:16-20`, `src/inspection/mod.rs:176`). The
operational-log emitter has no code path that unseals a credential (`src/operational_log_sink.rs:12-14`).
The reason is the promise in §3: an agent never holds the upstream credential. The compiler doesn't
enforce the rule, because `expose_secret` can be called anywhere, so review holds it. Two limits
remain. An upstream that echoes its request headers hands the credential back to the agent. Code
that runs inside the daemon, root, or a holder of `CAP_SYS_PTRACE` can read it from memory, which the
[threat model](concepts/threat-model.md) puts out of scope. On Linux the daemon marks itself
non-dumpable at startup, so another process of the same user can't read its memory or environment
(`src/process_hardening.rs:14-20`). On other platforms that step does nothing.

**One audit schema, two sinks.** Every audit event is one `AuditEvent` in one `audit` table. A proxied
request, an admin write, a security refusal or a native MCP call can raise it (§5.2).
`AuditRepository::record` inserts the row and, once it has committed, appends the same fields as a
JSONL line when `audit.jsonl_path` is set (`src/repo/audit.rs:176-190`). Native MCP dispatch inserts its
row inside its own transaction with `insert_on` and mirrors it after the commit
(`src/repo/audit_write.rs:3-8`, `src/native_authority/diagnostics.rs:79-80`). One schema means an
operator, a runbook and a log pipeline read one shape. The JSONL line carries the table's columns,
apart from `id` and `schema_version` (`src/audit_sink.rs:140-157`, `migrations/0001_init.sql:47-65`). Two sinks means the rows can be queried
through the admin API and bounded by retention, while the file survives losing the database volume. The
sinks aren't equal. SQLite is the record, and its failures matter: a failed write through `record`, or a failed probe, sets the flag that
makes the proxy refuse (§6.5). Rows that native dispatch writes with `insert_on` or `record_status` don't set it (§11). The mirror is best effort, and it logs and swallows its own I/O errors
(`src/audit_sink.rs:14-15`). Event names are plain strings that runbooks and CLI queries grep, so they
stay stable ([CLAUDE.md](../CLAUDE.md)). Nothing edits a row. Only the retention sweeper deletes them
(§5.3).

**Fail closed.** When Locksmith can't be sure that a request is authorized, resolved and recordable, it
refuses and sends nothing upstream. A refusal costs an agent a retry. A forward on a guess costs a
wrong account, a stripped credential or a lost record (§1.2). The table lists where the rule holds. Each
refusal is the answer to one missing guarantee.

| The guarantee is missing when | Refusal | Where | ADR |
|---|---|---|---|
| The selected credential can't be resolved: an unset environment variable, a sealed value that won't unseal or an `op://` reference that isn't cached | 503 `credential_unresolved` | `src/proxy/selection.rs:32-81`, `src/proxy.rs:571-640` | [ADR-credential-custody-backends](adr/credential-custody-backends.md) |
| The selected OAuth session is missing, pending or can't refresh | 503 with an `oauth_` code | `src/proxy/oauth.rs:26-211` | [ADR-oauth-credentials](adr/oauth-credentials.md) |
| The route's stored request policy no longer validates | 503 `request_policy_invalid` | `src/proxy/policy.rs:127-145` | [ADR-0006](adr/0006-route-request-policy.md) |
| The database takes no writes | 503 `audit_unavailable` | `src/proxy.rs:506-510` | [ADR-fail-closed-on-audit-write-health](adr/fail-closed-on-audit-write-health.md) |
| A route marked `egress: proxied` has neither `egress.mode` nor `egress_proxy` set | 503 `egress_proxy_unconfigured` | `src/client_pool.rs:35-45` | None yet |
| The agent has no allowlist, or no selected account on the route | 403 `tool_not_allowed` | `src/auth_v2/agent.rs:50-62`, `src/proxy/admission.rs:55-59` | None yet |
| The route's stored form differs from the one in the in-memory catalog | 503 `connection_not_active` | `src/proxy/admission.rs:50-54` | None yet |
| A policy that redacts or blocks can't scan a body | 403 or 502 `inspection_blocked` | `src/inspection/config.rs:155-175` | None yet |

The rule has exceptions. A request already past the write-health check when the database fails
can lose its row, and `/mcp` isn't gated by the flag (§1.2). Startup degrades instead of stopping when
a legacy `config.tools` credential doesn't resolve. `/readyz` then reports `tool_credentials_unresolved`
and the daemon still starts (§6.2, §6.5). The audit write after a response can't undo a response that the
upstream already sent. A route in the database isn't an exception. It reads its environment value per request,
so an unset variable is a per-request 503, not a startup failure.

**Existence-leak avoidance in errors.** The wire doesn't tell a caller what exists. A bearer token that
is missing, malformed, unknown, in the wrong namespace or wrong in its secret gets one status and code,
401 `invalid_credential`. A revoked agent gets the same one, because the lookup skips revoked rows
(`src/repo/agent.rs:198-206`). When the public id is unknown, the daemon still runs an argon2 hash
against a decoy. The timing of a miss is meant to match the timing of a wrong secret (`src/auth_v2/agent.rs:148-155`).
A token in the wrong namespace is refused before any hash (`src/auth_v2/agent.rs:223-227`). The audit row keeps the exact reason for the operator. The tool ACL runs
before the route lookup, so a route name the agent isn't granted gets 403 `tool_not_allowed` whether or
not the route exists (`src/proxy.rs:514-516`). Only names the agent holds a grant for can reach the 404
`tool_not_found`. The reason is that an attacker who can probe the wire could otherwise enumerate agents
and routes without ever guessing a secret ([error envelope](reference/error-envelope.md#q-8-existence-leak-avoidance)).
An expired agent that presents a bearer token with the right secret gets 401 `expired`. The secret is verified first, so a wrong one gets 401 `invalid_credential` (`src/auth_v2/agent.rs:158-181`).
An agent that presents a certificate isn't checked for expiry when it authenticates (`src/mtls/authenticator.rs:60-83`, `src/repo/agent.rs:227-239`).
Admission refuses it on an `/api` route it holds a grant for, with 401 `invalid_credential` (`src/registrations/admission.rs:146-156`).

**Egress modes and inspection limits.** Two controls guard the way out, in different places. Egress
enforcement decides which hosts a route may reach, and it runs outside Locksmith, in an egress proxy or
the network. Content inspection decides what a body may carry, and it runs inside Locksmith on the
plaintext. They fail differently. Egress enforcement in a proxy still holds when Locksmith's own configuration is
wrong, for the traffic sent through it. A `direct` route, or any route under `external`, needs the network to enforce it. Inspection still holds when an allowed host is the one being abused
([egress and inspection](concepts/egress-and-inspection.md)). Each route is `proxied` or `direct`.
`egress.mode: pipelock` sends proxied routes through `egress_proxy`. `external` connects them directly
and states that something else enforces egress, which Locksmith can't check. With no `egress.mode`, an
`egress_proxy` alone counts as `pipelock`. With neither, a proxied route is refused and never sent direct (`src/config.rs:61-90`, `src/client_pool.rs:35-45`, `:260-269`). Every
HTTP client the daemon builds ignores its `HTTP_PROXY` variables, so no route reaches a
proxy it doesn't name (`src/client_pool.rs:231-236`, `:432-437`). Upstream TLS verification can't be turned off, and
`tls.upstream_ca_bundle` only adds trusted roots (`src/config.rs:105-115`). A Pipelock that isn't in
`strict` mode still doesn't limit the hosts a route can reach. Inspection has limits too. The config sets a policy per route and direction.
By default a request policy blocks on a hit and fails closed when it can't scan. A response policy flags and fails open.
A policy whose scanners are only `injection` or sidecars flags by default. A policy that redacts or blocks fails closed
unless the operator says otherwise (`src/inspection/config.rs:112-175`). The built-in `injection` scanner is a phrase list, a tripwire and not a
defense. Classifier sidecars don't scan streamed responses (`src/inspection/sidecar.rs:12-13`).

**No config hot reload.** The daemon reads the YAML config once, validates it whole, and never swaps it
afterward (`src/main.rs:44-47`, `src/daemon.rs:206`). The daemon wraps the config in an `ArcSwap` that was meant for hot reload. No code stores a new config into it.
Every config struct denies unknown fields, so a typo stops startup. The operator credentials file and the TLS files
are read at startup too. Reload was planned as task T2.20 for the second milestone (`docs/archive/v2/SPEC.md:3221`). It stayed on
the post-1.0 track list (`docs/archive/v2/HANDOFF.md:282`) and was never built, so this is a gap more than a choice. The threat model
adds that a tampered config file then takes effect only at a restart that validates the whole file first
([T6](concepts/threat-model.md)). Database state is the exception, and it changes live: routes, agents, grants, bindings,
credentials, OAuth sessions and definitions (§5.3). Only the mTLS blocklists and CRLs refresh themselves.

**Independent auth surfaces.** The agent listener, the admin UDS and admin HTTPS each authenticate on their own.
The reason isn't recorded. The likely one is that a mistake or a compromise at one door shouldn't open another. Agents and operators hold
different credentials. A token carries its namespace, and each authenticator refuses the other's namespace with the
same 401 (`src/auth_v2/agent.rs:223-227`, `src/auth_v2/operator.rs:149-152`). The agent listener carries no admin route
(§5). `listen.auth_mode` and `listen.admin_https.auth_mode` each choose `bearer`, `mtls` or `both`, so agents can use
bearer tokens while admin HTTPS requires client certificates (`src/config.rs:288`, `:323-333`, `:402`). The admin UDS has no
network exposure. Its gate is the socket's file mode, `0660`, plus a token. Operator routes take the operator token, agent routes the agent token, and `register` the bootstrap token (`src/admin/uds.rs:225-238`, `:354-371`).
The bootstrap listener serves only `register`, so it needs only the bootstrap token (§5.1).

**Explicit account selection with no fallback.** An agent uses a route only through an account the operator selected for that agent.
A route's auth template is an option and not an inherited grant. With no selection the request gets 403 `tool_not_allowed`.
A selection whose source is unavailable gets 503. Locksmith never tries another account or the route's default
(`src/proxy/admission.rs:55-69`, `src/proxy/selection.rs:40-81`). The reason is that two agents may share
one account while a third uses another. A silent default would make an agent act as an account it was never
given. ADR-0003 shows the cost: a user-delegated agent must act as the operator's own Slack user, and an app agent keeps its
own identity ([ADR-0003](adr/0003-slack-route-and-binding.md)). The selection is read in the same SQLite snapshot as the grant
(`src/registrations/admission.rs:1-22`). Clearing one takes effect on the next request. 3.0.0 made this rule universal
([explicit account bindings](changes/explicit-account-bindings.md)). The decision has no ADR yet.

**Agent guidance ships with the binary.** The skills agents read at `/skill` are files under `skills/`, compiled in with
`include_str!` (`src/skill.rs:10-48`). A served service skill is its repository file, byte for byte, for that binary's version. The
reason is that the guidance and the behavior it describes then change together, and no deployment can serve guidance
from a different release. Serving a skill doesn't materialize a credential or contact an upstream (`src/skill.rs:1-2`). A
unit test fails until each new skill directory has its row in the table (`src/skill.rs:21-24`). The decision is in
[ADR-0007](adr/0007-agent-guidance-and-service-skills.md).

## 9. Architecture decisions

Decisions that a reader of the code can't reconstruct are recorded in `docs/adr/`. The ADRs
numbered 0001 to 0008 keep their numbers and file names. Every ADR added after them is named for
its decision and cited as `ADR-<name>`, so two branches can't take the same name silently. The
table is ordered by each ADR's Date. Where the Date is the same, numbered ADRs are ordered by
number and named ADRs by name.

| ADR | Decision | Status |
|---|---|---|
| [ADR-0001](adr/0001-binding-method-policy.md) | Keep upstream method policy with the binding | Accepted |
| [ADR-0002](adr/0002-slack-workspace-ingestion.md) | Check Slack workspace before sealing a token | Accepted |
| [ADR-0003](adr/0003-slack-route-and-binding.md) | Slack workspace is the route; identity and method policy are the binding | Accepted (rollout incomplete) |
| [ADR-0004](adr/0004-refuse-backend-switch-with-policy.md) | Refuse backend switching while method policies exist | Accepted |
| [ADR-0005](adr/0005-slack-unverified-credential-paths.md) | Refuse unverified stored selections and backends on Slack routes | Accepted |
| [ADR-fail-closed-on-audit-write-health](adr/fail-closed-on-audit-write-health.md) | Refuse proxied requests while the database takes no writes | Accepted |
| [ADR-0006](adr/0006-route-request-policy.md) | Restrict a route's requests with a route-level request policy | Accepted |
| [ADR-0007](adr/0007-agent-guidance-and-service-skills.md) | Vend agent guidance from skills/ and name each route's service | Accepted |
| [ADR-0008](adr/0008-dependency-license-policy.md) | Allow permissive dependency licenses only, and ship third-party notices with every release | Accepted |
| [ADR-admin-https-certificate-revocation](adr/admin-https-certificate-revocation.md) | Check operator certificates on admin HTTPS against their own blocklist and CRL | Accepted |
| [ADR-credential-custody-backends](adr/credential-custody-backends.md) | Let each credential choose its custody, and refuse when it can't be resolved | Accepted |
| [ADR-kind-taxonomy](adr/kind-taxonomy.md) | Give every route one of three kinds, tool, model or infra | Accepted |
| [ADR-oauth-credentials](adr/oauth-credentials.md) | Hold OAuth sessions sealed in Locksmith, and refresh them there | Accepted |

Comments in `src/`, `migrations/` and the Rust tests cite "ADR-0005" and "ADR-0008", with or without a decision number such as `D2`. They mean earlier records of the OAuth and custody designs, kept outside this repository. They don't mean the in-repo files `0005` and `0008` above, which cover Slack credential paths and the license policy. [ADR-oauth-credentials](adr/oauth-credentials.md) and [ADR-credential-custody-backends](adr/credential-custody-backends.md) restate those two designs as built. The release scripts and the Python license tests cite "ADR-0008" for the in-repo license policy.

[Operator consent](development/adr-operator-consent.md) is a related design note. It isn't in ADR
form, so it isn't in the table.

## 10. Quality requirements

This section turns the four goals in §1.2 into scenarios that a test can fail. The tree shows what
each goal breaks into. The table gives, for each scenario, the response Locksmith must give and the
test that proves it. What matters most is the first goal, because a regression there is a leak and not a
failed request. A proof is a smoke case, cited by its id, or a Rust or Python test under `tests/`. The
smoke cases run the real binaries against fake upstreams ([QA README](../qa/README.md)). Two scenarios
have no test that proves all of them; the table says so, and §11 lists them.

- **Locksmith**
  - **1. Credentials never reach agents or logs**
    - The agent's own credential headers never reach the upstream.
    - No read of a route or an agent's credentials returns a stored value.
    - A credential that can't be resolved is never replaced by another one.
  - **2. Proxied requests are authorized, and audited or refused**
    - The default is no access.
    - One audit row per request, or a refusal while it can't be written.
    - A proxied route goes out only through a configured proxy, or under `egress.mode: external`.
    - A revoked agent client certificate is refused on the agent listener.
    - A revoked operator certificate is refused on admin HTTPS, when its blocklist or CRL is configured.
  - **3. Operator control is live, with no restart, for database state**
    - A removed binding, removed grant, disabled route or revoked agent takes effect on the next request.
    - A config edit takes effect only at a restart. This is a stated limit.
  - **4. Refusals are predictable and documented**
    - A missing, malformed, unknown, revoked or wrong-secret credential gets the same 401 status and `invalid_credential` code.
    - A route's request policy refuses before the credential is read.
    - Refusals use one envelope with stable codes.
    - An unknown config field stops startup.

| Goal | Scenario | Expected response | Test that proves it |
|---|---|---|---|
| 1 | An agent sends its own `Authorization` and `x-api-key` headers to a route | The upstream sees only the selected credential. The agent's headers are gone | `qa/smoke/test_agt_proxy.py`, SMK-AGT-010 |
| 1 | An operator reads back a stored credential | The write answers with `secret_ref` and `set_at`. No read of the route or the agent's credentials holds the value | `qa/smoke/test_cat_custody.py`, SMK-CAT-020 |
| 1 | The selected environment variable is unset, or the selected `op://` reference can't be resolved | 503 `credential_unresolved` and no request reaches the upstream. For the unset variable, the audit row also carries `credential_cause` `selected_credential_unavailable` | `qa/smoke/test_agt_proxy.py`, SMK-AGT-014, proves the unset variable and the audit cause. `qa/smoke/test_cat_custody.py`, SMK-CAT-027, proves the 503 and the upstream count for the `op://` reference |
| 1 | A response matches a redaction pattern | The match is replaced. The audit row holds the pattern id, the count and a SHA-256 hash, and not the text | `qa/smoke/test_agt_controls.py`, SMK-AGT-043 |
| 2 | An agent with no allowlist calls a route | 403, and no request reaches the upstream. The test asserts the status and the upstream count, not the `code` | `tests/proxy_acl_test.rs`, `ts4_no_acl_denies_request` |
| 2 | An agent with a grant calls a route | One allowed `proxy_request` audit row of class proxy, with status 200, the route and auth method `bearer`. The test checks that the row carries an agent public id, not which one | `tests/proxy_acl_test.rs`, `ts1_valid_token_in_allowlist_returns_200_with_audit_identity` |
| 2 | The database stops taking writes, then recovers | 503 `audit_unavailable` with nothing forwarded, and `/readyz` 503 `database_unwritable` while `/livez` stays 200. After recovery, requests forward again | `tests/health_test.rs`, `test_proxy_refuses_without_dispatch_while_database_unwritable` and `test_readyz_503_while_database_unwritable_then_recovers`. `qa/smoke/test_dmn_db_unwritable.py`, SMK-DMN-083 to SMK-DMN-085 |
| 2 | A route marked `egress: proxied` has no egress proxy and no `egress.mode` | 503 `egress_proxy_unconfigured`, no upstream request and one `egress_unenforced` audit row | `tests/egress_mode_test.rs`, `proxied_route_without_proxy_fails_closed`. `qa/smoke/test_agt_egress_mode.py`, SMK-AGT-066 |
| 2 | An operator adds an agent client certificate's serial to the blocklist while the daemon runs | The next request after the reload interval is refused, with audit reason `revoked_by_blocklist` | `qa/smoke/test_tls_revocation.py`, SMK-TLS-024 |
| 2 | An operator adds an operator certificate's serial to the admin HTTPS blocklist while the daemon runs | Within the reload interval that certificate gets 401 `invalid_credential` and an `operator_auth_failure` row with reason `revoked_by_blocklist` and the serial. Another certificate from the same CA still works | `qa/smoke/test_tls_admin_revocation.py`, SMK-TLS-053 |
| 3 | An operator removes a binding, then a grant, sets an expiry, then revokes the agent | Each next request is refused: 403, 403, 401 and 401. The test sends requests to the in-process router and makes each change through repositories, not a live daemon. The authenticator is frozen, so each request counts as authenticated before the change | `tests/http_activation_test.rs`, `admission_rechecks_policy_lifecycle_and_binding_after_authentication` |
| 3 | An operator deletes a seeded route, which disables it | The next request is 404 `tool_not_found`, and nothing reaches the upstream | `qa/smoke/test_agt_proxy.py`, SMK-AGT-016 |
| 3 | An operator edits the config file while the daemon runs | Nothing changes until the daemon restarts. The case edits one setting, an audit mirror path: no file appears before the restart, and rows land in it after | `qa/smoke/test_dmn_state.py`, SMK-DMN-024 |
| 4 | A caller sends no credential, a malformed one, an unknown public id, or a known one with the wrong secret | Each gets 401 `invalid_credential`. Each test asserts the status, the envelope's `type` and its `code`, and checks the audit reason. The message differs for a missing credential (`src/auth_v2/mod.rs:33-34`) | `tests/proxy_acl_test.rs`, `ts6_missing_authorization_returns_401_and_audits`, `ts8_malformed_token_rejected`, `ts9_unknown_public_id_rejected` and `ts10_wrong_secret_rejected` |
| 4 | An expired agent sends a well-formed token with the wrong secret, then its own token | 401 `invalid_credential` for the wrong secret and 401 `expired` for its own. Nothing reaches the upstream | `qa/smoke/test_proxy.py`, SMK-PROXY-007, proves all of it. `tests/proxy_acl_test.rs`, `ts11b_expired_agent_with_wrong_secret_gets_invalid_credential`, proves the wrong-secret 401 and its audit reason |
| 4 | A request names a route that doesn't exist, and another names one that exists but isn't granted | Both get 403 `tool_not_allowed`, because the ACL runs before the route lookup. No test compares the two | `tests/phase_e_authless_test.rs`, `ts152_authless_tool_still_gated_by_acl`, asserts the code for an existing route outside the allowlist. `tests/audit_proxy_test.rs`, `proxy_records_unknown_tool_as_denied`, asserts the 403 and the audit event for an unknown route, not the code. `qa/smoke/test_agt_proxy.py`, SMK-AGT-083, asserts the code for an unknown name and for a granted route that is unbound |
| 4 | A request breaks a route's request policy, or the stored policy no longer validates | 403 `request_not_allowed` before the credential is read. 503 `request_policy_invalid` for the invalid policy, with nothing sent upstream | `tests/route_request_policy_proxy_test.rs`, `the_policy_is_checked_before_the_credential`. `tests/route_request_policy_daemon_test.rs`, `an_invalid_stored_policy_fails_closed` |
| 4 | A refusal on the admin API | The body has `message`, `type` and `code`. Two smoke cases check four admin refusals between them. No test checks all three fields across the `/api` refusals | `qa/smoke/test_cat_definitions.py`, SMK-CAT-070. `qa/smoke/test_adm_auth.py`, SMK-ADM-005 |
| 4 | The config has an unknown top-level field | The daemon refuses to start | `qa/smoke/test_dmn_config.py`, SMK-DMN-001 |

Two scenarios aren't fully proved. One is the pair of 403 answers for a missing route and a route that isn't granted.
The other is the envelope's three fields across the `/api` refusals. Both are in §11.

## 11. Risks and technical debt

This section lists what could hurt a deployment or slow a change, and what to do about it. The risk that
matters most is the concentration of credentials. Locksmith keeps or can resolve every upstream credential
that its agents use, in one process. Anyone who runs code inside the daemon, or as root, gets them all.
The design keeps agents away from credentials and narrows what the daemon exposes. It can't
remove this risk, and the [threat model](concepts/threat-model.md) puts it out of scope. The first goal in
§1.2 depends on keeping that process small and its host single-purpose. The rows after it run from risks
in the running system to debt in the documents.

| Risk or debt | Impact | Mitigation or next step |
|---|---|---|
| Code that runs inside the daemon, root, or a holder of `CAP_SYS_PTRACE` can read every credential in memory, and both sealing keys in the process environment | Every upstream credential and OAuth session the daemon holds is exposed | Run the daemon as its own user with the hardened unit (§7). On Linux the daemon is non-dumpable, so other processes of its user can't read it. Elsewhere the step does nothing, so the host's own rules for same-user processes govern (`src/process_hardening.rs:8-9`). Keep other services off the host. Threat model T7 and T8 |
| Egress enforcement lives outside Locksmith. `egress.mode: external` is a statement Locksmith can't check, and Pipelock outside `strict` mode doesn't limit hosts | A route moved to a new host sends its credential there, where nothing else enforces egress. An edit that changes the destination, protocol, MCP config or CA clears the route's bindings and reviewed grants, so no agent reaches the new host until the operator grants and binds it again. A backend switch is exempt from that clearing (§5.3) | Run Pipelock in `strict` mode and generate its allowlist with `locksmith egress policy --pipelock` ([egress and inspection](concepts/egress-and-inspection.md)) |
| A route's request policy sees only the method and the path ([ADR-0006](adr/0006-route-request-policy.md)) | A GraphQL write passes a path fence, a deny rule misses a path alias, and a body or query method override isn't seen | Deny `POST /graphql` where a fence must hold, name every alias in a deny rule, and prefer a narrower upstream credential |
| Content inspection is weaker than it sounds. The `injection` scanner is a phrase list, and classifier sidecars don't scan streamed responses | A paraphrased or encoded injection passes, and a streamed response on a sidecar route is refused or scanned by the built-in scanners only | Treat the phrase list as a tripwire, deploy a sidecar, and set `block` or `redact` deliberately. The area is listed in [Not yet documented](#not-yet-documented) |
| Audit has gaps while the database fails. A request past the write-health check can lose its row, refusals during an outage aren't audited, `/mcp` isn't gated, and native dispatch rows written with `insert_on` or `record_status` never set the flag | An outage can hide some requests from the audit record | The JSONL mirror copies only committed rows, so it doesn't recover a lost one. Watch `/readyz` for `database_unwritable` and for the one ERROR log line, to keep the window short. [ADR-fail-closed-on-audit-write-health](adr/fail-closed-on-audit-write-health.md) records the window. AGENT-471 decides whether the native rows should set the flag (`src/repo/audit.rs:176-190`, `src/repo/audit_write.rs:4-41`) |
| The Codex route forwards an agent's own `ChatGPT-Account-ID` header | An agent can name the account that a Codex request uses | Recorded in [ADR-oauth-credentials](adr/oauth-credentials.md). A fix needs a code change and a decision, tracked as AGENT-473 |
| The Slack rollout in [ADR-0003](adr/0003-slack-route-and-binding.md) is incomplete. Socket Mode traffic bypasses Locksmith after its setup | Frame traffic has no Locksmith request audit, and sealing a token doesn't prove that an agent holds none | Staging stays the pilot. ADR-0003 says runtime changes and cutovers must verify that agents hold no Slack token |
| One daemon owns one SQLite database, with no standby. Migrations are forward-only, and state moves only by backup with both sealing keys | A lost host or volume loses state until a restore. A bad upgrade can only be undone from a backup | Back up with `.backup` before an upgrade, keep the keys apart from the database, and keep the JSONL mirror (§7, [sealed-state recovery](operator/sealed-state-recovery.md)) |
| The gates run by hand. GitHub Actions is off, and a full local CI run is long | Nothing stops a landing that skipped `scripts/ci-local.py`, and timing tests fail on a busy host | The two-engine review and the release gate are the backstops ([local CI](development/local-ci.md)). Check the host load before reading a timing failure as a regression |
| Thirty-two decisions that this document states have no ADR, and neither have snapshot admission, the first decision in §4, or explicit account selection | A reader can't tell why they hold, or what changing one would break | Write the ADRs, starting with snapshot admission and explicit account selection. The list is in [Not yet documented](#not-yet-documented) |
| Source comments cite "ADR-0005" and "ADR-0008" in 50 lines across 19 files under `src/`, and they mean earlier records kept outside this repository | A reader who follows them lands on the Slack and license ADRs instead | §9 explains the clash. AGENT-469 replaces the comments with [ADR-oauth-credentials](adr/oauth-credentials.md) and [ADR-credential-custody-backends](adr/credential-custody-backends.md) |
| The header of `seed/catalog.yaml` names a plan file outside this repository (AGENT-470) | A public reader can't open the file it points to | AGENT-470 replaces the pointer or drops the line |
| Some pages no longer match the code. `docs/concepts/oauth-flow.md` claims an `oauth_bootstrap_complete` audit event that `src/` never emits, and `CLAUDE.md` lists too few CLI subcommands | Operators grep for an event that never appears, and contributors miss commands | AGENT-473 carries the page. The CLI list is not yet tracked |
| Two scenarios in §10 lack a full proof: the unknown route against the forbidden route, and the envelope across `/api` refusals | A regression in either could pass the suite | Add a test that compares the two 403 bodies, and one that asserts the three envelope fields on several `/api` refusals |
| Areas with no runtime view: native MCP dispatch, inspection, integration definitions, controlled OAuth consent, route backends and rate limits | A contributor has to read the code to follow them | [Not yet documented](#not-yet-documented) links the development pages that exist |

## 12. Glossary

These terms are used in this document, and the first group is the operator vocabulary. Operator-facing terms are defined once, in the
[glossary](reference/glossary.md), and the entries below agree with it.

| Term | Meaning |
|---|---|
| route | A named upstream, with its auth, egress and limits. Locksmith fronts an HTTP `tool` or `model` route at `/api/<name>`, and a native MCP route at `/mcp/<name>`. Its kind is `tool`, `model` or `infra`, and an `infra` route has no agent surface. |
| upstream | The URL a route forwards requests to. |
| agent | A program that calls routes through Locksmith with its own bearer token or client certificate. |
| operator | The person who installs Locksmith and manages routes, agents, grants and credentials. |
| grant | An operator's permission for one agent to use one route. Without a grant the agent gets `403 tool_not_allowed` on `/api`, or `403 connection_not_allowed` on `/mcp`. |
| account binding | An agent's selected account on a route: which credential Locksmith injects for that agent. |
| request policy | A route's `allow` and `deny` rules over method and path. A request passes only if an allow rule matches and no deny rule does. |
| method policy | An account binding's optional allow and deny list of upstream methods. |
| sealed credential | A credential Locksmith stores encrypted at rest under its sealing key. Reads never return the value. |
| sealing key | The key that seals credentials at rest, from `LOCKSMITH_CREDENTIAL_SEALING_KEY`. OAuth sessions use a separate key. |
| service | The provider a route reaches: `github`, `slack`, `linear` or `codex`. Set it with `metadata.service`, or Locksmith infers it from the upstream host or, for Codex, from the route's profile. |
| skill | Agent guidance in the Agent Skills format, served at `GET /skill` and `GET /skill/<name>`. |
| broker route | A route to a destination that holds the provider accounts itself. Locksmith sends one route-level key and names the calling agent. |
| admin UDS | The Unix-domain socket where the admin API listens. Its file mode limits who can connect, and every route needs a token. |
| audit row | The record of one request or admin write, kept in SQLite and optionally mirrored to a JSONL file. |
| write health | A shared flag that says whether the database takes writes. While it says no, the proxy refuses new `/api` requests. |
| egress proxy | A CONNECT proxy that routes marked `egress: proxied` go through, so that outbound traffic can be inspected. |
| native MCP | The `/mcp/<connection>` endpoint, where Locksmith holds the MCP session and exposes reviewed tools. |
| OAuth session | A sealed access token for one route and label, with a refresh token where the flow gives one. Locksmith refreshes it itself. |
| tool ACL | An agent's allowlist and denylist of route names. A grant is an allowlisted route; with no allowlist the agent may call nothing. |
| CRL | A certificate revocation list. Locksmith refreshes each listener's CRL on its own. It rejects revoked client certificates on each mTLS listener whose block sets `crl_url`: agent certificates under `listen.mtls`, operator certificates under `listen.admin_https.mtls`. |
| JSONL mirror | An optional file, rotated daily and by size, that repeats each committed audit row on a best-effort basis. On a separate volume it survives losing the database. |
| catalog | The in-memory copy of the routes in the database, refreshed when an admin write touches one. |
| custody mode | How Locksmith holds a route's static credential: an environment variable, a sealed value, or a 1Password reference. |
| response controls | A route's optional size cap, content-type allowlist and redaction patterns on the upstream response. |
| error envelope | The JSON shape of Locksmith's own errors on `/api` and the admin API, with a stable `code`. |
| bootstrap token | A token that lets a new agent enroll and receive its own bearer token. It is single-use by default, and `--reusable` allows several enrollments. |
| mTLS | Mutual TLS: the agent or operator presents a client certificate that a configured CA bundle validates. |
| ADR | An architecture decision record in `docs/adr/`. Numbered ADRs keep their numbers; later ones are named. |

## Not yet documented

These areas are open. Each is listed rather than guessed at.

- **§5 gaps** (AGENT-465 D-003): there is no standalone reference for the admin API's endpoints or
  for the audit event names and their `details` keys. The router and the code are the definition.
  The CLI reference documents each command.
- **§6 flows not drawn.** The TLS handshake and CRL check of agent certificate authentication, and of operator certificates on admin HTTPS.
  OAuth bootstrap and device login. Agent token rotation and deregistration, and operator revocation
  of an agent. The retention sweepers. §6.1, §6.2 and §6.4 name some of them only where they meet a
  drawn flow.
- **§8 and §10 gaps** (AGENT-465 D-005): §8 doesn't cover testing, or logging and tracing. Nor does it
  cover the response controls themselves: the size cap, the content-type allowlist and redaction
  patterns. §6.1 lists their refusals. The [response controls runbook](operator/runbooks/response-controls.md)
  covers operation. §10 has no scenario for performance or capacity, because §1.2 sets no goal for them.
  `benches/audit_write_bench.rs` measures audit writes.
- **Decisions stated in §1.2, §2, §4, §5, §6, §7 and §8 with no ADR yet**: thirty-two decisions. The admin
  substrate is required and legacy mode is gone (3.0.0). A route marked `egress: proxied` fails closed
  when neither `egress.mode` nor `egress_proxy` is set. The tool ACL denies by default. State lives in one process with an
  embedded SQLite database. The YAML config is read once, with no hot reload. One crate builds two
  binaries. Each kind of traffic gets its own listener, with its own auth mode. Migrations are forward-only, and the rollback
  is a restored backup. Two CLI commands work on the database file with the daemon stopped. An
  operator's write takes a seeded route out of the seed loader's reach. Operational logs are a
  separate store from audit, with their own retention and a secret-free rule. Revoking an agent strips
  its authority in one transaction. One daemon owns a database, enforced by a lock file beside it. The
  daemon hardens itself against processes of the same user: it is non-dumpable on Linux, and the
  programs it starts get a minimal environment. A listener that stops, or a port that can't bind,
  stops the whole daemon. An agent enrolls with a bootstrap token, single-use unless made reusable, whose scope becomes its reviewed
  allowlist, and enrollment selects no account. Locksmith ships as hardened systemd units in one Incus
  system container per instance, rendered from a site file. A route write that is saved but fails to activate
  stays saved, and admission refuses the route until the catalog reloads. Startup stops for a bad config,
  database, seed catalog, port or sealing key. It only degrades for an unresolved credential, an
  unreadable `op://` reference or a CRL that can't be fetched. A secret is held as a `SecretString`
  and kept out of every log, error, response and audit row. SQLite is the audit record, and the JSONL
  file is a best-effort mirror. Most credential failures get one 401 answer on the wire. Inspection
  defaults differ by direction: requests fail closed, and responses fail open unless the policy redacts or blocks.
  Every HTTP client the daemon builds ignores the proxy environment variables. Upstream TLS verification
  can't be turned off. The tool ACL runs before the route lookup, so an unknown route and an ungranted one
  get the same 403. Agent and operator tokens have separate namespaces that each authenticator enforces.
  Every config struct denies unknown fields. Errors that Locksmith's handlers raise on `/api` and the admin API share one envelope with stable codes.
  Database triggers clear a route's bindings and reviewed grants when its destination changes. A trigger keeps each
  integration definition revision immutable. The admin UDS checks no peer uid, and its gate is the socket's `0660` mode plus the token that each route takes.
- **Snapshot admission and explicit account selection**: the first decision in §4 has no ADR yet, and neither has explicit account selection (§8). See [HTTP grant changes](changes/explicit-http-grants.md) and [explicit account bindings](changes/explicit-account-bindings.md) for now.
- **Native MCP dispatch**: sessions, pinning, deadlines and protected context. See
  [native MCP](development/native-mcp.md), [native dispatch](development/native-dispatch.md) and
  [protected context](development/native-protected-context.md).
- **Native tool review and grants**: [tool review](development/native-tool-review.md) and
  [operator guide](operator/native-tool-review.md).
- **Inspection**: what content inspection can and can't catch, and the scanner sidecar protocol (`src/inspection/sidecar.rs`). See
  [inspection](development/inspection.md) and [egress and inspection](concepts/egress-and-inspection.md).
- **Integration definitions**: [integration definitions](development/integration-definitions.md).
- **Controlled OAuth consent**: [OAuth custody](development/oauth-custody.md) and
  [native OAuth](operator/native-oauth.md).
- **Route and broker backends**: the brokered-route flow and the backends admin API
  (`src/registrations/backends_api.rs`). §5.3 covers the tables. The CLI reference covers operation under
  [route backends](reference/cli-reference.md#route-backends), and ADR-0004 covers refusing a switch.
- **Rate limits**: how limits are enforced and their admin API. §5.3 covers the table. See
  [egress, inspection and limits](guide/10-egress-inspection-limits.md).

## Document history

| Date | Change |
|---|---|
| 2026-12-02 | Seeded at `ee0beeb` from the user-level page: sections 1 to 4, the ADR index and the glossary (AGENT-465 D-001). |
| 2026-12-02 | Fixed the findings of the three doc check runs: audit, error, credential and enrollment claims, the ADR-number note and the pending ADR list (AGENT-465 D-001). |
| 2026-12-02 | Added the route-kind, OAuth and credential-custody ADRs to §9 and settled §9's order for named ADRs. Pointed §4's second decision at them, and removed their entry from Not yet documented (AGENT-465 D-002). |
| 2026-12-02 | Wrote §5: the containers and listeners, the interfaces as contracts, and ownership of artifacts. Added two gaps to Not yet documented and a sixth decision without an ADR (AGENT-465 D-003). |
| 2026-12-02 | Fixed the first doc check run's findings in §5: the seed entry's required `auth`, the second database pool, the writers of sealed credentials and `registrations_meta`, the offline `migrate-bindings` writes, the triggers' history, the CRL cache, the broker identity header, the diagram boundary, and three more decisions without an ADR (AGENT-465 D-003). |
| 2026-12-02 | Fixed the second doc check run's findings in §5: what revoking an agent removes, the broker identity header's value, the audit field names, the writers of routes and the history of this section (AGENT-465 D-003). |
| 2026-12-02 | Fixed the third doc check run's findings in §5: the daemon's own `last_used_at` write, two more decisions without an ADR, the trigger wording, the listener authentication cells, the diagram's offline edge and a §5.2 row for the operators file and the blocklist, among other wording fixes (AGENT-465 D-003). |
| 2026-12-02 | Wrote §6 and §7: seven runtime flows as sequence diagrams, with each refusal of a proxied request, and the deployment view with its flowchart. Added a twelfth decision without an ADR (AGENT-465 D-004). |
| 2026-12-02 | Fixed the first doc check run's findings in §6 and §7: what startup binds before it serves, the order of the admission and credential steps, the response-phase refusals, the audit event for an OAuth egress refusal, the publisher's and operator's release checks, and three more decisions without an ADR (AGENT-465 D-004). |
| 2026-12-02 | Fixed the second doc check run's findings in §6 and §7: the order of the response-phase rows, the consent callback listener's bind, a certificate note on enrollment, the release gate, and two more decisions without an ADR (AGENT-465 D-004). |
| 2026-12-02 | Fixed the third doc check run's findings in §6 and §7: what the client certificate step loads and when it stops the start, redirects on a route with response controls, and one more decision without an ADR (AGENT-465 D-004). |
| 2026-12-02 | Corrected the final doc check's four blocking findings in §6 and §7 after it ran: the order of the response rows, five cited ranges, the claim about definitions in the §6 intro, and one more decision without an ADR (AGENT-465 D-004). Its eight advisory findings are filed as a follow-up. |
| 2026-12-02 | Wrote §8, §10 and §11: nine crosscutting concepts, the quality tree with seventeen scenarios and the test that proves each, and the risks and debt, with the concentration of credentials first. Sections 1 to 4 changed in one place: §1.2's first row points to §3 and §11 for the limits. §4 and the goals' order are unchanged. Added four decisions without an ADR (AGENT-465 D-005). |
| 2026-12-02 | Fixed the doc check's findings in §8, §10 and §11 over three runs: the limit on who can read a credential, the audit mirror's mitigation, the proof cited for several scenarios, a config citation and four more decisions without an ADR. Corrected the final doc check's three blocking findings after it ran: the history counts, the hot-reload paragraph, which now says reload was planned and deferred, and the claim about other platforms. Its eight advisory findings are filed as a follow-up (AGENT-465 D-005). |
| 2026-12-02 | Fixed the findings of the verify check and of the follow-up issues for D-001 to D-005: the hot-reload sources, the egress row, the credential-failure scenarios, the claim that responses come back unchanged, the bootstrap token's single use, the trigger history, the glossary and several rows of §5 to §8, §10 and §12. Added five decisions without an ADR, thirty-two in all, and corrected the concept page and CLAUDE.md on the admin UDS gate. Sections 1 to 4 changed in two places: §1.2's fourth goal and §3's agent and upstream rows (AGENT-465 D-005). |
| 2026-12-02 | Fixed the findings of the fourth, fifth and sixth doc check runs, and corrected the final check's four blocking findings after it ran (AGENT-465 D-005): the envelope covers only the errors that handlers raise, a seed catalog is validated only when it is applied, apart from the check on its own listener, the proxy rewrites `Location` and `Link` headers, and `/skill` with a client certificate; the health and skill endpoints need no credential only on `bearer` and `both` listeners, and under `mtls` the handshake requires a certificate; native MCP transport refusals are plain JSON and not JSON-RPC, and the config contract names `${VAR}` expansion; the blocklist and CRL cover the agent listener; agent expiry is checked at authentication on the bearer path only; the service resolver accepts a scheme's default port; `egress_proxy` alone counts as `pipelock`. Sections 1 to 4 changed in three places: §1.2's fourth goal and §4's matching row on refusals, and §2's row on the embedded database, which now says that only new `/api` proxying stops (AGENT-465 D-005). The §6.1 authenticate row now points to §5.2 for the no-certificate case. |
| 2026-12-02 | Fixed the second verify's blocking findings in §5 and the admin UDS gate (AGENT-465 D-005): the admin HTTPS authentication cell now says that an operator's certificate replaces its token and that agents and `register` always send theirs; the 401 claim names the endpoints that ignore the header and the native MCP transport checks that run first; the upstream request rewrite includes the `Accept-Encoding` setting on inspected routes and the broker route's own key; and the UDS gate in §8 and Not yet documented names the token that each route takes, as CLAUDE.md now does. ADR-0008's example of what `cargo-about` left out is corrected too. Sections 1 to 4 did not change. |
| 2026-12-02 | Fixed the third verify's blocking findings (AGENT-465): §3 no longer says a response can be wrapped, the §6.1 refusal table covers the refusals Locksmith raises, the `inbound_auth.token` warning sits in §6.2's agent port row, and the glossary's route and grant entries name `/mcp` and the `infra` kind. Sections 1 to 4 changed in one place: §3's upstream row. |
| 2026-12-02 | Narrowed the landing review's claims (AGENT-465): egress enforcement covers only the traffic sent through a proxy, the Pipelock allowlist needs `--pipelock`, and the audit refusal starts once the write-health flag is set. Sections 1 to 4 changed in three places: §2's egress row, §4's opening and §4's audit decision. §8's fail-closed row, §10's goal 2 and Not yet documented now name the settings that refuse a proxied route. |
| 2026-12-02 | Re-pinned to `2c78202` and moved the citations whose code had moved. Admin HTTPS checks operator certificates against its own blocklist and CRL. §5.1, §5.2, §5.3, §6.2, §6.3, §7, §8, §10, §12 and Not yet documented now say so, and §9 indexes ADR-admin-https-certificate-revocation. §6.1, §8 and §10 say that an expired agent gets `expired` only with its right secret (AGENT-496 D-004). |
