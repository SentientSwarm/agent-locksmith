# ADR-fail-closed-on-audit-write-health: Refuse proxied requests while the database takes no writes

Status: Accepted  
Date: 2026-11-24 (decided in AGENT-251; recorded 2026-12-02)

## Context

Every proxied request is meant to leave one audit row. Before 3.0.0, a database
that stopped taking writes was invisible: the audit insert failed, the request
had already gone upstream, and `/readyz` still answered ready. In one incident a
filesystem shutdown silently lost about 2.5 hours of audit rows.

Three facts shape the decision:

- SQLite audit inserts happen after the upstream answers, so a request can't wait
  for its own row without a second write per request.
- Withholding a response the upstream already sent invites the agent to retry an
  action the upstream has already taken.
- A daemon whose database fails at start can't open the WAL index, so it has
  nothing to serve (SQLite code 4618, `disk I/O error`).

## Decision

**One shared write-health flag, checked before dispatch.** `AuditRepository`
holds a `WriteHealth` flag (`src/repo/audit.rs:117`). A failed audit insert sets
it, and so does a failed write probe: the daemon rewrites the single row of
`db_write_probe` (migration 0029) every 2 seconds, with a 5 second timeout
(`src/repo/write_health.rs:22`, `:26`), so a failure is noticed when no traffic
arrives. Only a write that began after the latest failure, and succeeded, clears
it.

**While the flag is set, Locksmith refuses rather than proxies.** `/readyz`
answers `503 database_unwritable` (`src/app.rs:571`), while `/livez` stays 200.
Every `/api/*` request is refused with `503 audit_unavailable` after
authentication and before the ACL gate, and nothing goes upstream
(`src/proxy.rs:507`). One `ERROR` line marks the transition and one `INFO` line
the recovery.

**A daemon started on an unwritable database exits non-zero** naming the
database, rather than staying up and serving only health probes.

**Native MCP lifecycle audit is not gated.** `/mcp/{connection}` writes
best-effort diagnostics, not the per-request record this decision protects.

`docs/concepts/architecture.md` ("When the database stops taking writes")
describes the behaviour as built. `qa/smoke/test_dmn_db_unwritable.py`
exercises it on a rootless FUSE filesystem that returns `EIO`
(`qa/fakes/dmn_faultfs.py`).

## Consequences

- A request already past the check when the disk fails is still forwarded, its
  row is lost, and its upstream response is returned. The window is the requests
  in flight at the moment of failure; the flag is set by that failure, so every
  later request is refused.
- While the flag is set, the probe writes a small `security` audit row
  (`database_writes_recovered`) instead of rewriting its row in place. A disk
  with room for that row but not for a larger audit row can still clear the
  flag, admitting requests until the next audit insert fails (AGENT-359,
  deferred to 3.0.x).
- Refusals during an outage can't themselves be audited.
- Operators see `not_ready` from `/readyz` and can act on the filesystem;
  restarting the process doesn't help, and `/livez` says so by staying 200.

## Alternatives considered

- **A synchronous audit write before each dispatch.** Closes the in-flight
  window, but doubles SQLite write load on the hot path.
- **Withhold the response when the post-response audit write fails.** Records
  nothing more, and invites retries of side-effecting calls.
- **Stay up on an unwritable database, serving only `/livez` and `/readyz`.**
  Needs startup restructured around a missing database, for a state a loud exit
  already makes visible.
- **Gate `/mcp/{connection}` too.** Its lifecycle audit is diagnostic, so
  refusing native sessions would cost availability for no record the product
  promises.
