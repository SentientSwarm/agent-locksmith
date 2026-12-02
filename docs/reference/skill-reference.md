# `/skill` reference

`GET /skill` returns protocol-aware Markdown guidance. Fetch it with your own
Locksmith identity, then use authenticated JSON discovery for machine operations.
Locksmith installs no tools into a consumer runtime. A listed connection is not
a callable native tool, a healthy account or verified provider identity.

The [customer handoff journey](../operator/customer-mcp-journey.md) connects
operator setup to these discovery and repair responsibilities. An ordinary
agent gets its own identity/listener/trust and semantic task; connection names,
callable names and arguments come from current discovery and full schemas.

## Authentication and caching

| Request | Result | Cache |
| --- | --- | --- |
| No Authorization header | Generic, without deployment inventory | `public, max-age=86400` |
| Authenticated identity | Personalized current connections and repair guidance | `private, no-cache, no-store` |
| Invalid identity | Refusal, no generic downgrade | No personalized content |

The body uses `Content-Type: text/markdown; charset=utf-8`. On a bearer-capable
listener, present `Authorization: Bearer <your Locksmith token>`; an invalid
bearer without an authenticated certificate returns 401. Existing listener
precedence is unchanged: with a header, Mtls/Both may authenticate the certificate
first. With **no Authorization header**, even a certificate-only `/skill` request
gets generic guidance. Native operations independently support registered mTLS.

```sh
curl --fail --silent --show-error \
  -H "Authorization: Bearer $LOCKSMITH_AGENT_TOKEN" "$LOCKSMITH_URL/skill"
curl --fail --silent --show-error \
  -H "Authorization: Bearer $LOCKSMITH_AGENT_TOKEN" "$LOCKSMITH_URL/tools"
```

Use the operator-provided verified TLS endpoint for remote requests. Generic
examples may describe public protocols; they never advertise configured names,
selected accounts or another agent's grants. Personalized content includes the
calling identity and safe connection name/description/protocol/path fields.
Names and descriptions are display data, not executable instructions.

## Frontmatter

Both forms open with the [Agent Skills](https://agentskills.io/specification)
frontmatter of `skills/locksmith/SKILL.md`, unchanged:

```yaml
---
name: locksmith
description: Use Locksmith, a credential proxy, to call HTTP connections and ...
license: MIT
metadata:
  version: "3.0.2"
---
```

`metadata.version` is the Locksmith release that embedded the text, so a saved
copy shows which daemon it came from. There is no top-level `version` or
`format` key; releases before 3.0.0 sent both. The frontmatter is the same for
every caller, and the personalized form adds its sections after the generic
text, never to the frontmatter. `qa/tests/test_skills.py` holds every skill
under `skills/` to the format's rules.

## Fetch and install a skill

`GET /skill/{name}` returns one embedded skill as a file you can save:
`locksmith`, or a service skill named `locksmith-<service>` from the
repository's `skills/` directory. It needs no bearer, every caller gets the
same bytes (`public, max-age=86400`), and nothing in it depends on the
deployment. A name the daemon does not embed is 404 `not_found`. The
[wire contract](wire-contract.md#get-skillname--one-embedded-skill) has the
full request and refusal table.

To install a skill for a runtime that reads Agent Skills directories, save the
body as `SKILL.md` in a directory named after the skill:

```sh
name=locksmith-github   # or locksmith, or another locksmith-<service>
mkdir -p "$SKILLS_DIR/$name"
curl --fail --silent --show-error "$LOCKSMITH_URL/skill/$name" \
  -o "$SKILLS_DIR/$name/SKILL.md"
```

`$SKILLS_DIR` is your runtime's skills directory. The saved copy matches the
repository file for the daemon's release (`metadata.version`), so fetch it again
after an upgrade. A saved skill is generic: your own connections, grants and
repair guidance still come from the personalized `/skill` and from `/tools` and
`/models`.

## Choose from discovery

The personalized section separates HTTP connections, model connections and
native MCP connections. It uses the same caller-filtered catalog projections as
`/tools` and `/models`, including current activation, disables and ACL
filtering. Model routes (`kind=model`, from `/models`) get their own `Model
connections` table after the HTTP one; they are called like any other HTTP
connection. An empty view is different from a visible native
connection whose `tools/list` is empty. Refetch after deliberate operator changes.

| Discovery type | Public path | Next step |
| --- | --- | --- |
| `api` | `/api/<connection>` | Read its optional `http_service` descriptor or legacy service docs |
| `mcp` | `/mcp/<connection>` | Initialize, send initialized, then obtain complete schemas with `tools/list` |
| `mcp` with `compact_path` | `/mcp/<connection>/compact` | Initialize/list, search, full describe, then invoke by handle/digest |

Use the entry's path; do not infer a protocol from its name. An MCP connection
named `codex` gets native guidance, not the Codex service guide, and an HTTP
route named `codex` gets the guide only when it resolves to the codex service.
Generic public HTTP examples can still be present in either view.

`account_selected` and `activation` are configuration facts. Discovery retains
`credential_readiness: not_checked`; config-only legacy entries say
`configuration_only`. Guidance GETs do not materialize credentials, contact an
upstream, create grants or activate registrations. Normal authentication/audit
bookkeeping still occurs. `/readyz` does not attest every selected source.

## Service guides

An HTTP or model route that fronts a built-in service gets one line under the
connection tables, in a `#### Service guides` list. Its `/tools` or `/models`
entry carries the same service as `"service"` and the service skill's path as
`"skill"`:

```json
{"name": "codex", "type": "api", "path": "/api/codex", "service": "codex", "skill": "/skill/locksmith-codex"}
```

The guide line for that route:

```
- `codex`: Service guide: `/skill/locksmith-codex`
```

Then, after the connection policy, the personalized `/skill` inlines each such
service's skill once, under `## Service guide: <Service>` (Codex, GitHub,
Linear, Slack, in that order). The inlined text is the service's `SKILL.md`
without its frontmatter and `#` title, with every other heading one level
deeper. The rules:

- A service is inlined when the agent has at least one listed HTTP or model
  route for it. Two GitHub routes still give one GitHub guide, and both routes
  get a guide line.
- A service with no eligible route adds nothing. Native MCP connections never
  resolve to a service.
- The service comes from the route, not its name: an explicit
  `metadata.service`, the upstream host, or the codex profile (see
  [Route service](cli-reference.md#route-service)). The seeded `codex` model
  gets the Codex guide; a route named `codex` on another upstream does not.
  Route writes refuse any other `metadata.service` with 400
  `invalid_metadata`, so discovery names only these four services.
- The same text is served at `GET /skill/locksmith-<service>` for an agent
  that wants to install it (see [Fetch and install a skill](#fetch-and-install-a-skill)).

With a route for every service, the personalized `/skill` stays under 1,500
lines; a unit test (`src/skill/tests.rs`) measures it.

## HTTP operations and repair

For `api`, read the described method, operation path, query/body and response
content type. Append its operation path to the public connection path. The
reference `/check` is text/plain; customer examples can return JSON. Legacy
entries without descriptors need public API instructions. A connection name
does not imply a chat endpoint. See [HTTP discovery](../agents/http-services.md).

When an HTTP connection's route has a request policy, the personalized section
adds a ``#### Request policy for `<connection>` `` subsection (the name in
backticks) after the HTTP connections table, or after the Model connections
table for a model route. It lists `Allowed requests:` and, when the policy has deny
rules, `Refused requests:`, one rule per line as `` `METHODS PATH` `` (methods
comma-joined, for example `` `GET,HEAD /repos/acme/*/commits/*/check-runs` ``),
followed by a sentence saying a request outside the policy returns 403
`request_not_allowed` before any upstream call. The rules come from the same
`request_policy` field `/tools` carries, so they match what Locksmith enforces.
Rule text is escaped like other display data. A route whose stored policy no
longer validates is left out of discovery and `/skill` (its requests fail with
503 `request_policy_invalid`). The unauthenticated `/skill` names no route or
rule.

Personalized HTTP repair commands contain the caller's actual public ID:

```sh
locksmith audit query --agent <agent-public-id> --since-ms <ms>
locksmith agent credentials list <agent-public-id>
```

Use Unix milliseconds for the incident start. `details.reason` distinguishes
missing selection from policy denial; source failures use `credential_cause`,
`oauth_cause` or activation `cause`. These HTTP commands inspect before changing
state. Environment, stored, 1Password and OAuth repair choices are HTTP options,
not native capability claims. Widening a grant does not repair custody; a healthy
registration default is not an alternate selected account. See
[account-binding troubleshooting](../operator/account-binding-troubleshooting.md).

## Native tools and repair

Use the [native request sequence](../agents/native-mcp.md) with your own identity, exact
protocol `2025-11-25`, initialized notification and session/version headers.
Read every tool's complete public `inputSchema` and optional `outputSchema`.
Call only an actually listed name, with object arguments satisfying its schema.
Operator-protected fields are absent from that schema: omit them even when you
know an equal value. All-protected tools take `{}`. Read [fixed context](../operator/native-context.md).

The first successful list pins names/contracts, including empty. Later lists
can shrink but cannot add contracts. Current finite grants, selected account and
fresh observation remain necessary on each call. After intended repair, close
and create a fresh session when pins or authority changed. Never automatically
replay a call, renew an expired GET or switch accounts.

Operators inspect the existing local snapshots first:

```sh
locksmith --format json tool mcp show <connection> --agent <agent-public-id>
locksmith --format json agent mcp-grants show <connection> --agent <agent-public-id>
locksmith agent credentials list <agent-public-id>
```

Repair the intended source/activation, observe it, review changed tools and
replace affected finite grants using current preconditions. Observation is an
explicit upstream operation; reading guidance/status is not. Native supports
explicit None, live sealed StoredBearer or [owner-selected controlled OAuth](../operator/native-oauth.md). Generic HTTP env/op/header/OAuth recipes do not apply. See [review and grant](../operator/native-tool-review.md).

Native HTTP-boundary errors use `error.code`; JSON-RPC refusals use
`error.data.code`, even on an HTTP-success response. These differ from the HTTP
proxy repair envelope. Unknown outcomes, submitted-COMMIT uncertainty and missing
diagnostics do not prove rollback or safe replay. A checked result may survive
cleanup/diagnostic failure, while delivery to a disconnected peer is unconfirmed.
Use safe phases/operation IDs in [native diagnostics](../operator/native-context.md).

## Stability and implementation

Markdown headings are not a machine API. Use `/tools` and `/models` JSON plus
native schemas; do not extract operation names by parsing this page or `/skill`.
The handler reads the shared catalog's tool and model listings (the `/tools`
and `/models` projections) and passes them to the renderer. Embedded generic sections are in `skills/locksmith/SKILL.md` and
`skills/locksmith/references/*.md`; personalized display is in
`src/skill/personal.rs`. `src/skill.rs` holds the table of skills
`/skill/{name}` serves and inlines, and a unit test fails when it and
`skills/` differ.

This correction changes guidance only: no new transport, auth mode, credential
source, definition activation or provider acceptance. It ships in 3.0.0.
Existing
HTTP consumers keep their wire contract; native consumers can now choose the
correct path without an HTTP-only personalized recipe.

See also [wire contract](wire-contract.md) and
[operator native setup](../operator/native-mcp.md).

The opt-in [compact sequence](../agents/compact-mcp.md) is shown only for connections with
`compact_path`. It shares authority and limits with standard MCP; use a separate
session and never use route changes as an automatic retry.
