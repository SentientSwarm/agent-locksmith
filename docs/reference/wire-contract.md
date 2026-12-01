# Wire contract (agent-developer reference)

What an agent sees when calling locksmith. Use this as the spec for
wiring any agent (hermes, openclaw, or your own) through a Locksmith
deployment.

## Authentication

Every agent-facing endpoint (except `/livez`, `/readyz`, `/version`,
`/skill` and `/skill/{name}`) requires a bearer token in the `Authorization` header:

```
Authorization: Bearer lk_<22-char-public-id>.<43-char-secret>
```

The bearer is issued by the operator via `locksmith agent register`
(see [connector onboarding](../operator/connector-onboarding.md)).
It identifies the agent and carries its ACL — the agent NEVER sends
provider API keys. Locksmith strips agent-supplied
`Authorization` / `x-api-key` / `host` headers before forwarding
upstream.

For mTLS-deployed agents (`auth_mode: mtls | both`), the bearer
is replaced by a client certificate; the cert's CN/SAN/URI maps to an
agent record.

Native entries use the separately bounded [MCP interface](../agents/native-mcp.md),
require current registered identity and never route through `/api`. Manual
None/live StoredBearer connections support explicitly reviewed per-tool grants
and committed dispatch; connection visibility alone grants no tool authority.
An opted-in [compact facade](../agents/compact-mcp.md) uses the same authority and dispatcher.
[Owner-selected controlled OAuth](../operator/native-oauth.md) uses the same finite
workflow. Supported local definition-backed connections use the separate
[operator activation workflow](../operator/integration-definitions.md) before
account and tool authority are granted. Hosted provider adoption remains outside
this bounded profile.
Existing HTTP behavior below is preserved.

## Endpoints

### `GET /livez` — liveness

```
HTTP 200 application/json
{"status": "live", "uptime_seconds": 3600}
```

Unauthenticated. Use as a Kubernetes liveness probe.

### `GET /readyz` — readiness

```
HTTP 200 application/json
{"status": "ready", "uptime_seconds": 3600}
```

Or, while the database is not taking writes (AGENT-251; proxied requests
are refused with `503 audit_unavailable` meanwhile, and both clear when a
write succeeds, within about 2 seconds):

```
HTTP 503 application/json
{"status": "not_ready", "reason": "database_unwritable"}
```

Or, when any tool with auth has unresolved credentials:

```
HTTP 503 application/json
{"status": "not_ready", "reason": "tool_credentials_unresolved", "tools": ["foo", "bar"]}
```

Unauthenticated. Use as a Kubernetes readiness probe / orchestrator
gate. It is not a per-agent binding/source-health probe.

### `GET /version` — build metadata

```
HTTP 200 application/json
{"name": "agent-locksmith", "version": "2.0.0"}
```

Unauthenticated.

### `GET /skill` — agent skill rendering

Auth-optional. With a valid agent bearer, returns a personalised
markdown blob describing the agent's catalog (its allowed tools and
model routes, ACL, audit-debug recipes, and the guide of each service
it can use; see [Service guides](skill-reference.md#service-guides)).
Without a bearer, returns a generic
form (no operational leak — same content for every requester).

```
HTTP 200 text/markdown; charset=utf-8
Cache-Control: private, no-cache, no-store        (personalised)
Cache-Control: public, max-age=86400              (generic)

---
name: locksmith
description: Use Locksmith, a credential proxy, to call HTTP connections and ...
license: MIT
metadata:
  version: "3.0.1"
---

# Locksmith — agent skill
...                                               (generic text, both forms)

---                                               (personalised only)

## Personalized for `my-first-agent`

You're authenticated as **my-first-agent** (`public_id=...`).

### Tools eligible under your ACL
...
#### HTTP connections                              (tool routes, from /tools)
...
#### Model connections                             (model routes, from /models)
...
#### Service guides
- `github`: Service guide: `/skill/locksmith-github`
...
## Service guide: GitHub                           (skills/locksmith-github, inlined once)
...
```

The body follows the [Agent Skills](https://agentskills.io/specification)
format. Both forms open with the same YAML frontmatter, `name: locksmith`,
a `description`, `license: MIT` and `metadata.version` (the Locksmith
release, for example `"3.0.0"`). There is no top-level `version` or
`format` key; releases before 3.0.0 sent both. Useful for an LLM-based agent
to bootstrap its tool catalog at startup. See the
[`/skill` reference](skill-reference.md#frontmatter).

### `GET /skill/{name}` — one embedded skill

Auth-optional, like `/skill`. Returns one skill the daemon embeds, by name:
`locksmith` (the generic `/skill` text) or a service skill under the
repository's `skills/` directory (`locksmith-<service>`). The body is the same
for every caller and carries no deployment inventory: a valid bearer does not
personalize it, and an invalid one is refused as on `/skill`.

```sh
curl --fail --silent --show-error "$LOCKSMITH_URL/skill/locksmith-github"
```

```
GET /skill/locksmith-github

HTTP 200 text/markdown; charset=utf-8
Cache-Control: public, max-age=86400

---
name: locksmith-github
description: ...
---
...                                               (skills/locksmith-github/SKILL.md, byte for byte)
```

| Request | Result |
| --- | --- |
| A served name, with or without a valid bearer | 200, the skill's bytes |
| A served name with an invalid bearer | 401 `invalid_credential` |
| Any other name: unknown, empty (`/skill/`), not lower case, or containing an encoded `/` | 404, type and code `not_found` |

The 404 body never repeats the requested name. A service skill is its
`SKILL.md` alone; `locksmith` is the same text `/skill` serves without a
bearer. See [fetch and install a skill](skill-reference.md#fetch-and-install-a-skill).

### `GET /tools` — kind=tool discovery

```
HTTP 200 application/json
Authorization: Bearer lk_...

{
  "tools": [
    {"name": "tavily", "type": "api", "path": "/api/tavily", "description": "Tavily search API"},
    {"name": "github", "type": "api", "path": "/api/github", "description": "GitHub REST API v3",
     "service": "github", "skill": "/skill/locksmith-github"}
  ]
}
```

Returns ONLY `kind=tool` registrations the calling agent's allowlist
permits. `kind=model` and `kind=infra` are filtered out (use `/models`
for models; infra is operator-only).

Active database entries also report `activation: active`, `account_selected`
and `credential_readiness: not_checked`. An optional validated `http_service`
describes methods, paths, query/body fields, response types, errors and examples.
Use the [versioned HTTP service contract](../agents/http-services.md) to construct calls;
its descriptions do not enforce method/path grants. Unrelated metadata stays
private. Legacy entries without a descriptor retain their existing behavior.

An entry whose route fronts a built-in service also carries `"service"`
(`codex`, `github`, `linear` or `slack`) and `"skill"`, the path of that
service's skill (`/skill/locksmith-<service>`). `GET /skill/{name}` serves
that skill. Entries without a service have neither key. The service is the route's
`metadata.service` when the operator set one, else Locksmith infers it from the
upstream host or the Codex profile. A route write with any other
`metadata.service` is refused with 400 `invalid_metadata`. See
[Route service](cli-reference.md#route-service). To list the routes that have
one:

```sh
curl --fail --silent --show-error \
  -H "Authorization: Bearer $LOCKSMITH_AGENT_TOKEN" "$LOCKSMITH_URL/tools" \
  | jq '.tools[] | select(.service) | {name, service, skill}'
```

An entry whose route has a request policy also carries `request_policy`, the
rules Locksmith enforces on `/api/{tool_name}/...`; entries without one have
no such key:

```json
"request_policy": {
  "allow": [{"methods": ["GET", "HEAD"], "path": "/repos/example-org/*/commits/*/check-runs"}],
  "deny": []
}
```

A request is admitted only when it matches an `allow` rule and no `deny`
rule. See [HTTP discovery](../agents/http-services.md#request-policy) for the
rule syntax and the [CLI reference](cli-reference.md#route-request-policy)
for the operator side.

### `GET /models` — kind=model discovery

```
HTTP 200 application/json
Authorization: Bearer lk_...

{
  "models": [
    {"name": "anthropic", "type": "api", "path": "/api/anthropic", "description": "Anthropic Messages API"},
    {"name": "openai",    "type": "api", "path": "/api/openai",    "description": "OpenAI Responses + Chat Completions API"},
    {"name": "codex",     "type": "api", "path": "/api/codex",     "description": "OpenAI ChatGPT plan auth (codex CLI flow; device-code OAuth)",
     "service": "codex", "skill": "/skill/locksmith-codex"}
  ]
}
```

Same shape as `/tools`, but `kind=model` only, including `service` and
`skill` (the seeded `codex` model resolves to `codex`). The personalized
`/skill` lists these routes in its `Model connections` table. Both lists and
personalized `/skill` show ACL eligibility, not proof of explicit selection or
source health.

### `ANY /api/{tool_name}/{*path}` — proxy hot path

The provider call. Locksmith:

1. Validates the bearer.
2. Checks the agent's ACL against `tool_name`.
3. Looks up the registration in the catalog.
4. Requires an explicit `(agent, registration)` binding, including `none`.
   Missing selection denies with 403 before dispatch; no registration default.
5. If the route has a request policy, the method and canonical path must
   match it and no method-override header may be sent (403
   `request_not_allowed`).
6. If the agent's binding has a method policy, it must allow the method
   segment (403 `method_not_allowed`), whether or not the route has a
   request policy. Steps 5 and 6 run before the rate limit and before any
   credential is resolved.
7. Resolves only the selected source; unavailable sources deny with 503.
   Strips agent-supplied auth and injects only that selected credential.
8. Forwards to the registration's `upstream + /{*path}`.
9. Streams the response back.
10. Audits.

`/api/{tool_name}/` reaches `upstream + /` and `/api/{tool_name}` the
`upstream` URL exactly (query kept in both), through the same steps. Use them
for APIs served at the root, such as DuckDuckGo's instant answers, or at the
base URL itself, such as a GraphQL endpoint. Redirects and `Link` targets that
point at the bare upstream come back as `/api/{tool_name}` too.

#### Method + path passthrough

The HTTP method, request body, query string, and remaining path
segments after `tool_name` are forwarded as-is. So calling
`POST /api/anthropic/v1/messages` with a JSON body lands on
`POST <anthropic.upstream>/v1/messages` with the same body.

#### Headers

**Stripped from the agent's request** (defense-in-depth):

- `Authorization` (always — even when `auth: none`)
- `x-api-key` (always)
- `host`
- The target's own auth header (e.g., `x-api-key` for anthropic
  registrations, `Authorization` for bearer ones)

**Forwarded as-is**: any other header the agent sends (e.g.,
`anthropic-version`, `content-type`, custom application headers).

**Injected by locksmith**:

- For `AuthSpec::Header { header, env_var }`: `<header>: <env-var-value>`
- For `AuthSpec::Bearer { env_var }`: `Authorization: Bearer <env-var-value>`
- For OAuth: `Authorization: Bearer <access_token-from-explicitly-selected-session>`
- For `AuthSpec::None`: nothing.

The selected Header/Bearer source may reference environment, stored credentials
or 1Password. OAuth requires a nonempty session label and complete, consistent
provider metadata; bootstrap alone does not authorize use. The agent never sees
the injected credential. Every call comes from an enrolled agent; legacy
identityless mode was removed in 3.0.0.

#### Response headers

Locksmith returns the upstream's response headers, minus hop-by-hop ones.
A header the upstream sends more than once, such as `Set-Cookie` or `Link`,
arrives as every value it sent.

URLs in `Link` and `Location` that point under the route's upstream base
are rewritten to the same path under the route on Locksmith. The new base is
`<scheme>://<Host header>/api/<route>`, where the scheme is `https` on the
TLS listener and `http` otherwise. GitHub pagination therefore works as
usual: follow `rel="next"` and the next page goes through Locksmith with the
same credential. Only the link target itself is rewritten (the whole
`Location` value, or each `<...>` in `Link`), and only when it starts with
the configured upstream exactly, including case and port, and continues with
a path. URLs to other hosts, URLs inside another URL's query, and links to
the bare upstream base are left as they are. If the request has no `Host`
header, or it is not a plain host and port, nothing is rewritten.

Behind a TLS-terminating front end, the plain-HTTP listener sees `http`, so
rewritten links use `http://<public host>`. Make the front end redirect or
refuse plain HTTP, or agents following such a link would send their bearer
unencrypted.

Locksmith does not follow redirects. The agent receives the upstream's
3xx. A relative `Location` (`/v1/next`, `next`) is first resolved against
the upstream request, and a `Location` under the route's upstream is then
rewritten as above, so following it goes back through Locksmith with the
same credential. On a route with response controls, a redirect comes
back with its headers and an empty body; the controls apply to the final
response. Without a usable `Host` header nothing is rewritten, and
a same-host `Location` with a different scheme or port is not under the
upstream base, so it is left as an absolute upstream URL. A redirect to
another host (for example GitHub's tarball and log downloads,
which point at signed storage URLs) keeps its original `Location`; the
agent fetches it directly, without Locksmith's credential, over its own
egress. Use a client that follows redirects (`curl -L`, most HTTP
libraries by default) and drops `Authorization` on a host change, which
standard clients do.

#### Streaming

Locksmith streams the upstream response body chunk-by-chunk. SSE
streams (Anthropic, OpenAI completion streaming) work natively — no
buffering. R-N6 contract: ≤100ms first-byte added latency.

When response controls are configured (`max_size_bytes` /
`content_type_allowlist` / `redaction_patterns`), behavior depends
on the policy:

- `max_size_bytes` only → stream with size cap (truncates with
  marker if exceeded; see below).
- `redaction_patterns` → buffer the whole response, apply regex,
  then return.
- `content_type_allowlist` → stream-time pre-check.

## Error envelope

Every error locksmith generates on the proxy path renders as:

```json
{
  "error": {
    "type": "...",     // auth_error | authz_error | authorization_error | not_found | bad_request | payload_too_large | rate_limit_error | availability_error | egress_error | inspection_error | upstream_error | timeout | response_size_exceeded | response_content_type_disallowed
    "code": "...",     // specific machine-readable code
    "message": "..."   // human-readable explanation
  }
}
```

An error status returned by the upstream itself (for example a provider's
429 or 500) passes through with the upstream's own body; it is not wrapped
in this envelope.

Codes:

| HTTP | type | code | When |
|---|---|---|---|
| 400 | `bad_request` | `bad_request` | Request body unreadable, or larger than the registration's body limit on a request that is not a Codex `/responses` call. |
| 400 | `bad_request` | `upstream_path_escape` | The request path would leave the route's upstream base path, as Locksmith or the upstream may resolve it. Nothing is sent. |
| 400 | `bad_request` | `path_too_long` | The upstream URL path (base included, after Locksmith decodes the request path once) still holds an escape and is too long to check against the base path: over 16 KiB, or 8 KiB when it needs folded readings. Nothing is sent. |
| 401 | `auth_error` | `invalid_credential` | Bearer missing, malformed or rejected (uniform wire code), or the agent is no longer active. |
| 403 | `authz_error` | `tool_not_allowed` | ACL denies, or no explicit account binding; audit distinguishes the cause. |
| 403 | `authorization_error` | `method_not_allowed` | The agent's binding has an [upstream method policy](cli-reference.md#upstream-method-policy) that refuses the method segment. Nothing is sent. |
| 403 | `authorization_error` | `request_not_allowed` | The route's request policy refuses the method or path: no `allow` rule matches, a `deny` rule matches, the path is not canonical (a `%`-escape, a character outside `A-Z a-z 0-9 - . _ ~`, an empty, `.` or `..` segment, a trailing slash or the bare route root) or a method-override header was sent. Nothing is sent. |
| 403 | `inspection_error` | `inspection_blocked` | A request inspection rule with verdict `block` matched, or, on a route set to fail closed, the request body could not be judged (a scanner timed out or failed, or the body was compressed or oversized). Nothing is sent. See [journey 10](../guide/10-egress-inspection-limits.md). |
| 404 | `not_found` | `tool_not_found` | Allowlisted name that is not registered or not enabled. |
| 413 | `payload_too_large` | `codex_body_too_large` | Codex `/responses` request body over the route's `body_limit_bytes`. Nothing is sent. |
| 429 | `rate_limit_error` | `rate_limited` | The agent's [rate limit](cli-reference.md#rate-limits) on this route (requests a minute or requests in flight) is used up; `Retry-After` gives the seconds to wait. Nothing is sent. |
| 502 | `upstream_error` | `upstream_error` | Upstream unreachable, the request to it failed, or its response body could not be read. |
| 502 | `response_content_type_disallowed` | `response_content_type_disallowed` | M7 content-type allowlist rejected the response. |
| 502 | `response_size_exceeded` | `response_size_exceeded` | M7 size cap exceeded on a buffered response (redaction configured). Streamed responses are truncated instead; see below. |
| 502 | `inspection_error` | `inspection_blocked` | A response inspection rule with verdict `block` matched, or, on a route set to fail closed, the response could not be judged (a scanner timed out or failed, or the body was compressed, oversized or an unscanned stream). The upstream response is not passed on. |
| 503 | `egress_error` | `egress_proxy_unconfigured` | The route needs an egress proxy and none is configured; an `egress_unenforced` security audit row is written. Nothing is sent. |
| 503 | `egress_error` | `upstream_client_unavailable` | The upstream HTTP client for the route could not be built. Nothing is sent. |
| 503 | `availability_error` | `request_policy_invalid` | The route's stored request policy no longer validates; the route fails closed and is left out of discovery until the operator sets or clears it. Nothing is sent. |
| 503 | `availability_error` | `backend_unavailable` | The route's broker failed its last health probe. Nothing is sent. |
| 503 | `availability_error` | `connection_not_active` | Registration is not active in the running daemon (for example, persisted and runtime state differ). |
| 503 | `auth_error` | `credential_unresolved` | Selected source unavailable; no alternate/default dispatch. |
| 503 | `availability_error` | `audit_unavailable` | The database is not taking writes, so the request's audit row could not be written; refused before dispatch. `/readyz` reports `database_unwritable` until a write succeeds. |
| 503 | `auth_error` | `oauth_session_missing` | OAuth tool but no session bootstrapped. |
| 503 | `auth_error` | `oauth_refresh_failed` | OAuth session degraded, or this request's refresh failed; operator action required. |
| 503 | `auth_error` | `oauth_reconnect_required` | An earlier refresh failed after trying the token endpoint; the session must be signed in again. |
| 503 | `auth_error` | `oauth_sealing_key_unset` | OAuth tool but daemon has no sealing key. |
| 504 | `timeout` | `timeout` | Upstream took longer than configured timeout. |

For 403, the operator checks audit `details.reason`: `account_binding_missing`
requires `locksmith agent credentials list <agent-public-id>` then deliberate
`locksmith agent set-credential <agent-public-id> <tool> --auth 'bearer=<ENV_VAR>'`
(or an approved supported source). Only `not_in_allowlist` / `in_denylist`
justify reviewing ACL policy. For 503, inspect selected references/labels/status,
repair that source, and never retry with an alternate account/default/no auth.
See [binding troubleshooting](../operator/account-binding-troubleshooting.md).

**Existence-leak avoidance (Q-8)**: agent-facing errors don't reveal
whether a name exists in the catalog. Without a valid bearer every
`/api/{name}/...` request returns 401. With a valid bearer, a name outside
the agent's allowlist returns 403 `tool_not_allowed` whether or not it is
registered. 404 `tool_not_found` is returned only for a name the agent is
allowed that is not registered or not enabled.

## Streaming contract details

For Anthropic / OpenAI / streaming completion-style:

- Upstream response `Content-Type: text/event-stream` flows through
  unchanged.
- Heartbeat / keepalive frames are forwarded as-is.
- Stream truncation (size cap exceeded): locksmith forwards the bytes
  that fit under the cap, appends the literal marker
  `\n{"_locksmith":"response_size_exceeded"}\n`, and ends the stream.
  The status stays as sent (usually 200). The marker is not an SSE
  `data:` frame and no `[DONE]` frame follows, so a client should treat
  an unterminated stream that ends with this marker as truncated.

## Audit fields agents can correlate against

If your agent wants to correlate locksmith's audit rows back to its
own logs, the stable identifiers are:

- `agent_public_id` — your agent's stable public ID (the part before
  the `.` in your bearer).
- `tool` — the registration name in the URL.
- `path` — the suffix after `/api/{tool}/`.
- `oauth_session_id` (OAuth requests) — sha256-derived; stable across
  access-token refreshes within a session.

Locksmith does NOT pass through arbitrary correlation IDs — if you
need request-level correlation, your agent should set its own
identifying header (e.g., `x-request-id: ...`) which locksmith
forwards untouched.

## Operator routes that change this contract

Agents cannot call these; they are on the admin socket (or admin HTTPS) with
an operator credential. They are listed because they change what an agent's
`/api` calls and discovery return.

| Route | Effect |
|---|---|
| `PUT /admin/operator/tools/{name}/request-policy` | Set a tool route's request policy (body `{"allow": [...], "deny": [...]}`). |
| `GET /admin/operator/tools/{name}/request-policy` | Show it (`request_policy`, or `null`; a stored policy that no longer validates shows `null` with `request_policy_invalid: true`). |
| `DELETE /admin/operator/tools/{name}/request-policy` | Clear it; the route is no longer restricted by a route policy. |
| `PUT`, `GET`, `DELETE /admin/operator/models/{name}/request-policy` | The same for a model route. |
| `PUT /admin/operator/tools/{name}`, `PUT /admin/operator/models/{name}` | A route's `metadata.service` sets the `service` and `skill` its discovery entry shows. A value other than `codex`, `github`, `linear` or `slack`, or one on a native MCP route, is refused with 400 `invalid_metadata`. |

Changes apply to the next admitted request, without a restart. See the
[CLI reference](cli-reference.md#route-request-policy) for the rule syntax,
bounds and errors.

## Worked example: Anthropic

```http
POST /api/anthropic/v1/messages HTTP/1.1
Host: <locksmith-host>:9200
Authorization: Bearer lk_EXAMPLEpublicIdXXXXXXX.EXAMPLE-secret-not-a-real-token-XXXXXXXXXXX
anthropic-version: 2023-06-01
Content-Type: application/json

{
  "model": "claude-haiku-4-5",
  "max_tokens": 100,
  "messages": [{"role": "user", "content": "Hello"}]
}
```

What locksmith forwards to Anthropic:

```http
POST /v1/messages HTTP/1.1
Host: api.anthropic.com
x-api-key: sk-ant-...                            ← injected from .env
anthropic-version: 2023-06-01                    ← passed through
Content-Type: application/json                   ← passed through

{ ... same body ... }
```

What flows back: Anthropic's response (status, headers, body),
streamed through locksmith with one audit row written.

## See also

- [`openclaw.md`](../agents/openclaw.md) — openclaw integration recipe.
- [`hermes.md`](../agents/hermes.md) — hermes integration recipe (planned).
- [`examples/`](../agents/examples/) — curl + Python + TypeScript snippets
  (planned).
- [`../concepts/error-envelope.md`](error-envelope.md) —
  conceptual deep-dive on the envelope shape + Q-8.
- [`../concepts/agent-identity-and-acl.md`](../concepts/agent-identity-and-acl.md)
  — bearer token semantics + ACL evaluation.
