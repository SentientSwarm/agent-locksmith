# ADR-fail-closed-on-audit-write-health: Refuse proxied requests while the database takes no writes

Status: Accepted  
Date: 2026-11-24 (decided in AGENT-251; recorded 2026-12-01)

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
- A database that takes no writes can fail at start in more than one way.
  Opening or migrating it can fail, for example when SQLite can't open the WAL
  index (extended code 4618, `disk I/O error`), and then there is nothing to
  serve from. Or it can open and still fail its first write probe.

## Decision

**One shared write-health flag, checked before dispatch.** `AuditRepository`
holds a `WriteHealth` flag (`src/repo/audit.rs:117`). A failed audit insert
through `record`, the path proxied requests use, sets it, and so does a failed
write probe: the daemon rewrites the single row of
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

**A daemon started on an unwritable database has two main outcomes.** If
opening or migrating the database fails, it exits non-zero with
`database: <error>`, which carries the SQLite error and no path
(`src/daemon.rs:39`, `:1023`; `src/main.rs:56-59`). If the database opens but
the first write probe fails, it starts with the flag set: not ready, refusing
`/api/*`, and clearing by itself once writes succeed (`src/daemon.rs:299-310`).
A write that fails between those two points, in the seed catalog load or the
legacy `config.tools` bootstrap, also exits non-zero, with that step's own
error (`src/daemon.rs:1036-1077`).

**The flag doesn't gate native MCP.** `/mcp/{connection}` never reads it. A
native `tools/call` already fails closed on its own record: it commits an `mcp_admitted` audit row before the tool call is
sent upstream, and refuses if that commit fails
(`src/native_authority/dispatch_audit.rs:21-32`,
`src/native_authority/dispatch.rs:102`). That commit and the terminal
diagnostic don't update the flag. The other native rows, the lifecycle and
terminal diagnostics, are best-effort and aren't checked against it. They
aren't the per-request record this decision protects.

`docs/concepts/architecture.md` ("When the database stops taking writes")
describes the behaviour as built. `qa/smoke/test_dmn_db_unwritable.py`
exercises it on a rootless FUSE filesystem that returns `EIO`
(`qa/fakes/dmn_faultfs.py`).

## Consequences

- A request that passes the check before the failure is recorded is still
  forwarded, its row is lost, and its upstream response is returned. The window
  ends when the failure is recorded, not when the disk fails: the gate reads
  only the flag (`src/proxy.rs:506-510`), and only a failed probe or `record`
  audit write sets it (`src/repo/write_health.rs:63-73`, `:148-151`;
  `src/repo/audit.rs:185`). It covers the requests in flight at the failure
  and any that arrive before the next failed probe or audit write; every later
  request is refused until the flag clears.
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
- **Stay up when the database can't be opened or migrated, serving only
  `/livez` and `/readyz`.** Needs startup restructured around a missing
  database, for a state a loud exit already makes visible. A database that
  opens but fails its first probe does stay up, since the flag already reports
  it.
- **Gate `/mcp/{connection}` on the flag too.** `tools/call` already fails
  closed on its own admission commit, and lifecycle audit is diagnostic, so
  refusing native sessions would cost availability for no record the product
  promises.
