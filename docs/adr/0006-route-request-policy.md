# ADR-0006: Restrict a route's requests with a route-level request policy

Status: Accepted  
Date: 2026-11-29

## Context

A route seals one credential and forwards whatever method and path an admitted
agent sends. Some credentials can do far more than an agent needs. The case that
prompted this (AGENT-412): a fine-grained GitHub token can't read check runs,
because it has no Checks permission, so a merge wait can't see which check
failed. A classic token with the `repo` scope can read them, but it can also
write to every repository its user reaches. Other broad credentials have the same
shape: the upstream offers no narrower credential, so the narrowing has to happen
in Locksmith.

The binding method policy (ADR-0001) restricts one agent's binding to a list of
Slack-style method names. It can't express REST paths with ids in them, and it is
per binding, so a new binding starts unrestricted.

## Decision

**The route owns the policy.** An operator sets at most one policy per HTTP tool
or model route, stored in its own table, `route_request_policies`, keyed by the
route name with `ON DELETE CASCADE`
(`migrations/0030_route_request_policies.sql:5-6`). The restriction belongs to
the credential, and a broker route holds that credential once for every agent: a
per-binding policy would have to be repeated for each agent, and a binding added
later would be unrestricted, which is the wrong default for a broad token. A
separate table, not a `registrations` column or `metadata`, because route PUT
rewrites the whole row and would overwrite the policy and flip the route's
activation. The policy is set, shown and cleared live through
`PUT`/`GET`/`DELETE /admin/operator/{tools,models}/{name}/request-policy` and
`locksmith tool|model request-policy`. Only tool and model routes have these
paths: infra registrations have no agent surface, so there is no infra
request-policy path, and an infra name under `tools` or `models` is refused with
409 `wrong_kind`. Native MCP routes (`mcp_streamable_http`) have no `/api` path
and are refused with 400 `request_policy_unsupported`.

**Pattern language.** A policy is `allow` and optional `deny` lists of rules;
each rule is a method set and a path pattern (`src/request_policy.rs:31-42`).
Methods come from GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, or `*` for all
seven, which must then be the rule's only method entry; HEAD is not implied by
GET, and a request with a method outside these seven never matches. A path is
absolute and made of literal segments (RFC 3986 unreserved characters only,
never `.` or `..`), `*` for exactly one whole non-empty segment, and `**` as the
last segment only, for zero or more remaining segments. No partial wildcards, no
`**` in the middle, no regex, no general glob, no new dependency. Bounds: 64
rules in total, 512 bytes and 32 segments per path. `allow` must hold at least
one rule; a route that should allow nothing is disabled instead. The same
bounded parser validates at write (400 `invalid_request_policy`) and again at
read.

**Deny wins.** A request passes only if it matches at least one `allow` rule and
no `deny` rule (`src/request_policy.rs:163`), as in ADR-0001. A deny-only fence
is written as `allow * /**` plus the deny rules.

**Refuse non-canonical paths, never normalize.** Under a policy, the raw path
after `/api/<route>` must already be canonical: every segment is made of RFC 3986
unreserved characters only (`A-Z a-z 0-9 - . _ ~`), so no `%`, no sub-delimiters
and no `:` or `@`, and there is no empty, `.` or `..` segment and no trailing
slash. The route root never matches. As a backstop, the
URL the proxy would send must carry exactly the route's base path followed by
that raw path, on the same origin (`src/proxy/policy.rs:86`). Requests carrying
`X-HTTP-Method-Override`, `X-HTTP-Method` or `X-Method-Override` are refused,
since some upstreams honour them and would turn an allowed GET into a write.
Locksmith never guesses how an upstream decodes a path, so an encoded alias
(`hook%73` for `hooks`) can't slip past a deny rule.

**Order and composition.** The route policy runs at admission, after the
agent-active, grant, disabled-or-not-HTTP, activation and binding-presence
checks (`src/proxy/admission.rs:28-59`) and before the binding method policy;
both must allow (`src/proxy/policy.rs:13`, called from
`src/proxy/admission.rs:60`). Both run before the rate limit
(`src/proxy.rs:535`), before any credential is resolved or injected and before
anything is sent upstream, so a refused request costs no rate-limit budget. A
refusal is 403 `request_not_allowed`, a `security` audit row with event
`request_policy_denied` and `details.reason` (`denied_by_rule`, `not_allowed`,
`path_not_canonical`, `method_override_header`), and an Info operational-log
line with route, method and reason only. The code differs from the binding
policy's `method_not_allowed`, so the operator can tell which policy refused.
The policy is read in the same SQLite admission snapshot as the grant and binding
(`src/registrations/admission.rs:72`), so a request that starts after a policy
write returns sees the new policy; already-admitted requests may finish. The
broker health probe is operator-configured, not an agent request, and is not
subject to the policy.

**Invalid state fails closed.** A stored policy that no longer parses or
validates answers 503 `request_policy_invalid` (`availability_error`). The
request's audit row has status 503, decision `denied` and `details.cause:
request_policy_invalid`; unlike the 403 refusal it is not a `security` row. An
Error operational-log line is written, and nothing is sent upstream
(`src/proxy/policy.rs:127`). The route is left out of `/tools`, `/models` and
`/skill` while it is invalid. The code is the policy's own, not the binding
policy's `credential_unresolved`, so the cause is visible. `GET` reports
`request_policy_invalid: true` without echoing the stored text, and `DELETE`
clears it.

**The policy outlives route changes.** It survives route PUT (upstream, egress,
key, description), disable and enable, key rotation, seed reload and restarts.
A backend switch keeps it too, and it applies to whichever backend is active.
This differs from ADR-0004, which refuses a switch while a binding method policy
exists because the backend stash can't carry per-binding policies; a route
policy isn't stashed or deleted by a switch, so nothing is lost. One exception:
changing an HTTP route's protocol away from `http` while it has a policy is
refused with 409 `request_policy_present` by a `BEFORE UPDATE OF protocol`
trigger (`migrations/0030_route_request_policies.sql:14`), so a policy never
sits unenforced on a native route. Only a clear (admin `DELETE` or `--clear`)
or deleting the route removes it, and deleting a route only removes its row
when the route is operator-owned. A route still flagged as seeded (`seed: true`
in `tool get`) is only disabled by a delete, so its policy stays and applies
again after enable.

**Agents see the policy.** `/tools` and `/models` add `request_policy: {allow,
deny}` to each HTTP entry that has one. The personalized `/skill` adds a
"Request policy for `<connection>`" subsection after the HTTP connections
table for a tool route, or after the Model connections table for a model
route: "Allowed requests", plus "Refused requests" when there are deny rules.
Both come from the stored policy, so they can't drift from
enforcement.

## Consequences

An operator can hand agents a broad credential and forward only the part of the
upstream API they need: a read-only route allowing GET and HEAD on a handful of
paths with the owner as a literal segment, or a main route that allows
everything except a deny list of destructive and administrative calls. Routes
without a policy behave exactly as before; an upgrade adds none.

The fence sees only the method and the path. Four costs follow:

- **GraphQL is outside it.** Every GraphQL query and mutation is `POST` to one
  path, so a path deny list can't tell a read from a write there. An operator
  who needs a deny fence to hold denies `POST /graphql` (or the upstream's
  equivalent), at the cost of every client feature that uses it. Request-body
  rules are out of scope.
- **A deny fence holds only against the paths it names.** An upstream that
  serves one resource under two paths (GitHub's `/repositories/<id>/...`
  beside `/repos/<owner>/<repo>/...`) or matches paths case-insensitively can
  be reached around a deny rule that names one form, so a fence must deny
  every alias. A body or query parameter that overrides the method
  (`_method` on a `POST`) is invisible, like GraphQL. Override headers are
  compared case-insensitively with `_` read as `-`, as CGI-style servers fold
  them. An alias or case variant that no allow pattern matches is refused. A
  body or query method override passes wherever the method that carries it
  (usually `POST`) passes: an allow rule matches it, no deny rule does, and
  no binding method policy refuses it.
- **Deny patterns end in `**` wherever the upstream accepts `/` inside a
  parameter.** A mid-path `*` matches one segment, so a deny rule like
  `PUT /repos/*/*/branches/*/protection` misses a branch named `feature/x`.
  Write `PUT,POST,PATCH,DELETE /repos/*/*/branches/**` instead. Allow lists are
  safe the other way round: an unexpected depth is refused.
- **Any path outside the unreserved characters is refused.** A ref containing
  `/`, a label or file path with a space, an encoded branch name, or a segment
  with `:`, `@`, `+`, `,` or `=` (`/v1/x:batchGet`, `/digest/sha256:abc`) can't
  pass a policy, even where the character needs no encoding. Agents on a read
  route use ids and commit SHAs; on a deny-fenced main route those calls are
  lost.

A deleted and recreated route starts without a policy. The migration 0009
triggers have also removed its grants and bindings by then, so no agent can call
it until the operator re-grants; the operator re-applies the policy before that.

Operator writes on an existing route, accepted or refused, are audited as
`request_policy_changed` (a database error while looking the route up writes no
row); an accepted PUT's row carries the full rules in `details.request_policy`,
and a refused one adds `details.code`. Request refusals are audited without the
query string, headers or credential. Locksmith never follows an upstream
redirect (`src/client_pool.rs:228`), so a redirect can't carry an allowed
request to a path the policy would refuse.

## Alternatives considered

**A narrower credential minted by the upstream** (for GitHub, an App
installation token per trust boundary). Rejected: it needs one App per trust
boundary, which is unwieldy outside a centrally managed setup, and it solves only
the one upstream. The route policy works for any broad credential. The cost is
that the token belongs to a person, so its calls are attributed to that user, and
its scope is bounded by Locksmith rather than by the upstream.

**Extend the binding method policy (ADR-0001).** It is per binding and limited
to method names. Repeating a path policy on every binding of a broker route
would leave each new binding unrestricted until the operator noticed. Binding
policies stay as they are, for routes whose identities need different methods,
and both apply.

**Normalize the path before matching** (decode per segment, resolve dot
segments). Rejected: the matcher would have to guess each upstream's decoding,
and any difference between that guess and the upstream is a way past a deny
rule. It also adds parser surface.

**Regex or general glob patterns.** Rejected, as ADR-0001 also excludes them:
an unbounded language is hard to read rule by rule and hard to bound. Literal
segments, `*` and a final `**` cover REST resource paths with ids.

**A policy column on `registrations`.** Rejected because route PUT rewrites the
row and the catalog compares it for activation; a policy write would flip the
route to pending.
