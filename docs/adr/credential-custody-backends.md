# ADR-credential-custody-backends: Let each credential choose its custody, and refuse when it can't be resolved

Status: Accepted  
Date: 2026-12-02

## Context

A route first had one way to hold a static credential. It named an environment
variable, and the daemon's host exported the value. That had three costs:

- Every static credential sat in cleartext in the host's environment.
- Operators who kept credentials in 1Password had to export each one into that environment
  first, so 1Password became a requirement for every credential.
- OAuth tokens were sealed at rest and static keys weren't, an accident of history rather
  than a design.

A missing variable was also the hardest failure to read. Locksmith forwarded the request
without a credential, and the upstream answered 401 as if the agent were at fault.

The decision was first recorded in an earlier stack-level design record dated 2026-07-07.
That record left the timing of 1Password resolution to a later design. This ADR restates
the decision from the code as built, including that timing. Line citations refer to commit
`ee0beeb`.

## Decision

**Custody is a property of each credential.** A route's credential, and each account
binding's credential, picks one of three custody modes through its `auth` kind
(`src/registrations/auth_spec.rs:62-99`). Each kind holds a name, a handle or a reference,
never the value:

| Custody mode | `auth` kinds | Locksmith holds | The value comes from |
|---|---|---|---|
| env | `header`, `bearer` | an environment variable's name | the daemon's environment |
| stored | `stored_header`, `stored_bearer` | a `secret_ref` handle | a sealed row in `credential_secrets` |
| op | `op_header`, `op_bearer` | an `op://` reference | 1Password, through the `op` CLI |

Because no `auth` kind carries a value, no read of a route or account binding can return
one.

**Stored values are sealed under their own key, and never revealed.** The operator sets a
value once, with `PUT /admin/operator/{tools|models|infra}/<name>/credential` or its account-binding
counterpart. Locksmith seals it with the same AES-256-GCM primitive as OAuth sessions, under
`LOCKSMITH_CREDENTIAL_SEALING_KEY` (`src/secret/credential_sealing.rs:25`). It stores the
result under a new `secret_ref` (`src/repo/credential_secrets.rs:49-71`). The response
names that handle and when it was set, never the value (`src/registrations/api.rs:914-918`).
This key is separate from the OAuth key, so either can be rotated or lost alone.

**op references resolve off the request path.** The `OpResolver` reads each referenced
`op://` value with the `op` CLI and caches it in memory. It reconciles that cache at startup
and after each catalog or account-binding change (`src/secret/op_resolver.rs:221-261`,
`src/daemon.rs:1262`). A request reads only the cache and never runs `op`
(`src/secret/op_resolver.rs:184`). A reference that fails to resolve stays out of the cache,
and the failure is logged.

**An unresolvable credential is a loud 503.** Locksmith materializes only the credential that
the agent's account binding selects. When a static credential fails, the request gets
`503 credential_unresolved`, and nothing goes upstream (`src/proxy.rs:2689-2700`). The causes
include these:

- an environment variable that is unset or empty (`src/proxy/selection.rs:32-38`);
- a stored value that is missing, tombstoned or can't be unsealed, or a store with no
  sealing key (`src/secret/materialize.rs:12-35`);
- an `op://` reference that isn't in the cache (`src/proxy.rs:614-640`).

The audit row is `credential_unavailable`, and its `details.credential_cause` tells the
causes apart (`src/proxy.rs:2713-2716`). Stored and op failures also write an
operational-log warning. Locksmith never falls back to another credential.

**A sweeper retires sealed values nothing references.** It runs only when the credential
sealing key is set, every `credential_store.sweep_interval_seconds`
(`src/daemon.rs:347-357`, `:903-939`). First it tombstones each live value that nothing
references, once the value is older than `orphan_grace_seconds`. Then it hard-deletes
tombstoned rows older than `tombstone_retention_days` (`src/config.rs:208-244`). The
defaults are hourly sweeps, a 3600-second grace with a 60-second floor, and 7 days'
retention. A value counts as referenced while a route, account binding, route backend,
backend binding or live OAuth client names it (`src/repo/credential_secrets.rs:190-202`).
Replacing a route's value tombstones the old one at once, if nothing else references it
(`src/registrations/api.rs:891-908`).

## Consequences

- An operator can wire a credential with no 1Password and no edit to the host's environment,
  by storing it in Locksmith.
- Operators who keep credentials in 1Password, or export them from other tooling, carry on
  as before.
- A misconfigured credential fails at its first request, with a named 503 and an audit cause.
  It no longer looks like the agent's fault, as an upstream 401 did.
- There is a second key to generate, keep and rotate. Losing
  `LOCKSMITH_CREDENTIAL_SEALING_KEY` loses every stored value, and each must be set again.
  `locksmith rekey-credentials` re-seals the store under a new key while the daemon is
  stopped.
- Without that key, every stored credential fails with `503 credential_unresolved`.
- A value changed in 1Password is picked up at the next daemon start. A resync keeps values
  already cached, and resolves every reference it hasn't cached, new or previously failed
  (`src/secret/op_resolver.rs:116-124`).
- An env value comes from the daemon's environment, which is fixed when the process starts.
  Changing one needs a restart.
- There are three custody modes to document and test, not one.

## Alternatives considered

- **Environment variables only, filled from 1Password.** Rejected: it kept 1Password a
  requirement for every credential, and left static values unsealed outside Locksmith.
- **Stored values only.** Rejected: it would break deployments that export credentials, and
  drop 1Password for operators who rely on it.
- **Dropping 1Password.** Rejected: operators who use it would lose its access control, its
  audit and its single source of truth.
- **A KMS, or a different cipher.** Rejected: AES-GCM with a per-row nonce was already in use
  for OAuth and needs no outside service.
- **Sealing the value inside the `auth` JSON.** Rejected: every read would then need to redact
  it. A separate table behind a handle keeps `auth` free of values by construction.
- **Resolving `op://` references per request.** Rejected: running the `op` CLI for each
  upstream call would add latency and a failure point to every request.
- **One sealing key for OAuth sessions and stored values.** Rejected for now, so that each key
  has its own blast radius. The record left merging them open for later.
