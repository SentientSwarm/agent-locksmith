# `locksmith` CLI reference

The `locksmith` binary is the operator + agent self-service CLI.
It talks to a running `locksmithd` daemon via the admin UDS (default)
or admin HTTPS.

## Global flags

| Flag | Default | Description |
|---|---|---|
| `--socket <path>` | `/var/run/locksmith/admin.sock` | Admin UDS path. |
| `--admin-url <url>` | (none) | Admin HTTPS URL. Overrides `--socket`. |
| `--ca-bundle <path>` | (none) | PEM CA bundle for verifying admin HTTPS. |
| `--format <fmt>` | `table` | Output format: `table` / `json` / `yaml`. |

The CLI also reads:

- `LOCKSMITH_OP_TOKEN` — operator wire token (`lkop_...`).
- `LOCKSMITH_AGENT_TOKEN` — agent wire token (`lk_...`).
- `LOCKSMITH_ADMIN_URL` — same as `--admin-url`.
- `LOCKSMITH_CA_BUNDLE` — same as `--ca-bundle`.

## Guidance and diagnosis

The daemon's [`GET /skill`](skill-reference.md) distinguishes
HTTP connections from native MCP tools; it is not a new CLI subcommand. Native
repair uses existing `tool mcp show`, `agent mcp-grants show`, `agent credentials
list` and `audit query`. Status reads do not observe upstreams. Deliberate
observation/review/grant writes use the [native operator guide](../operator/native-tool-review.md);
HTTP env/op/header/legacy OAuth options must not be used as native repair recipes.
Controlled native OAuth uses the owner-bound [select-oauth flow](../operator/native-oauth.md).
Existing command syntax/help and authentication are unchanged.

## Subcommands

### `integration` and `tool from-definition` — offline authoring

`integration import --file FILE` saves one strict immutable definition;
`integration get ID --revision N` reads the exact revision.
`tool from-definition NAME --definition ID --revision N --auth-profile ID
--upstream URL [--allow-private-destination] [--protocol-version V]` creates a
disabled pinned native connection. `V` is the upstream's MCP revision,
`2025-11-25` (default) or `2025-06-18`; it is fixed once the connection exists. No provider request, account selection, credential or grant occurs.
General edits/enable remain refused for these derived instances.

`tool activate-definition NAME --if-match REVISION [--compact]
[--oauth-profile PROFILE_ID]` deliberately promotes a supported local pin; read
the opaque `definition_control.revision` from `tool get NAME --format json`.
Only controlled OAuth declarations use the explicit trusted profile option.
`tool deactivate-definition NAME --if-match REVISION` disables a pin and clears
its local authority while retaining sealed accounts. Both commands accept
`--format json`. A stale revision refuses; use a fresh GET after conflicts or an
uncertain outcome. An exact current-state retry only reconciles the runtime
catalog. Activation alone grants nothing: repair ACL, explicit account selection,
observation, reviews and finite grants, then use fresh sessions. See
[complete schema, examples and repair limits](../operator/integration-definitions.md).


### `bootstrap-operator` — mint operator credential (offline)

```bash
locksmith bootstrap-operator --name <name>
```

Self-contained. Doesn't talk to a daemon. Generates a fresh
structured token (`lkop_<public_id>.<secret>`), argon2-hashes the
secret, writes operators.yaml content to **stdout**, prints the
cleartext wire token to **stderr** ONCE.

| Flag | Default | Description |
|---|---|---|
| `--name <name>` | `default` | Operator display name (audit attribution). |
| `--header true\|false` | `true` | Include YAML comment header in stdout. |

Use `--header false` for piping into a sealed-cred mechanism.

### `agent` — agent management (operator)

```bash
locksmith agent register --name <name> [--allowlist X,Y] [--denylist Z]
locksmith agent list
locksmith agent get <public_id>
locksmith agent modify <public_id> [--allowlist ...] [--denylist ...]
locksmith agent revoke <public_id>
locksmith agent prune-revoked [--dry-run]
```

| Flag | Description |
|---|---|
| `--name` | Unique name. |
| `--allowlist a,b` | Comma-separated tool/model names the agent can call. |
| `--denylist x,y` | Comma-separated names the agent CANNOT call (deny wins when both match). |
| `agent set-cert-identity <public_id> <identity>` | Bind an mTLS certificate identity. |

`register` returns the bearer once; a name already in use is refused with
409 `agent_name_conflict`, over the admin socket, admin HTTPS and the
bootstrap listener alike. `revoke` sets the agent's row
to revoked; subsequent calls 401. In the same write it removes the agent's
account bindings (including those stashed for inactive route backends), its
grants and its native grant sets, and audits `agent_revoke` with their counts.
`prune-revoked` removes what revokes made before this change left behind,
listing each agent's bound routes but never credential values; `--dry-run`
reports without changing anything, and a second run finds nothing. Omitted/null/empty allowlists grant nothing.
Names must be existing enabled tool/model registrations. `modify --allowlist`
replaces the full set; `--allowlist -` clears it. Omitted modify fields stay
unchanged. `grants_reviewed` distinguishes old policies needing offline review;
it does not attest activation or credential readiness. Denylist still wins.
Each `modify` writes one `agent_modify` operator audit event whose details
give the before and after value of every field it changed (`allowlist`,
`denylist`, `expires_at`); a metadata change is recorded as changed, not by
value.

#### Explicit account bindings

```bash
locksmith agent set-credential <public_id> <reg> --auth bearer=<ENV_VAR>
locksmith agent set-credential <public_id> <reg> --auth header=<Header>:<ENV_VAR>
locksmith agent set-credential <public_id> <reg> --no-auth
locksmith agent set-credential <public_id> <reg> --oauth-session <label>
locksmith agent set-credential <public_id> <reg> --stored-bearer-stdin      # value on stdin
locksmith agent set-credential <public_id> <reg> --stored-header-stdin [--header <Name>]
locksmith agent select-oauth <public_id> <reg> --label <label> --if-match <account-revision>
locksmith agent unset-credential <public_id> <reg>
locksmith agent credentials list <public_id>
```

`set-credential` upserts an explicit account binding for one agent on one
registration. After the current ACL check, the proxy uses only that selected
source; an absent binding is denied rather than inheriting the template. See
[`concepts/per-agent-credentials.md`](../concepts/per-agent-credentials.md)
for the design and the OAuth single-grant trap.

`--oauth-session` requires a nonempty explicit label (`default` is literal). It
copies the selected registration's current OAuth metadata into the binding.
Later template changes do not redirect that binding's refresh exchange. Old
empty-placeholder bindings require deliberate re-selection.

`--stored-bearer-stdin` and `--stored-header-stdin` read one value from stdin,
never argv: printable ASCII, at most 8 KiB, one trailing newline ignored. A
header value may hold inner spaces or tabs (`Basic <b64>`); a bearer holds
none. They seal it for this agent alone, replacing its current binding on
the route. A stored bearer is sent as `Authorization: Bearer <value>`. A stored
header is sent bare, in `--header` or else the route's own header (its
`header:` auth), for APIs that refuse a bearer (Linear wants
`Authorization: <key>`). On a route whose auth names no header, pass
`--header`; without it the write is refused (400 `invalid_stored_credential`)
rather than sealed as a bearer. Both need `LOCKSMITH_CREDENTIAL_SEALING_KEY`.
The daemon checks the value too, for any client: a header value may hold
inner spaces or tabs, a bearer none, and neither may be empty, padded or
hold a control character (400 `invalid_stored_credential`).

`unset-credential` is idempotent — removing an absent binding returns success.
After clearing, subsequent requests to that registration are denied until an
explicit binding is set again.

`set-credential` (including `--broker` and stored values) writes one
`agent_credential_set` operator audit event, and `unset-credential` one
`agent_credential_unset`. The event's `tool` is the registration, and its
details name the new and previous binding by kind, with the header name, OAuth
session label or stored `secret_ref` where the kind has one. A refused
write, once the agent is found, is recorded too, with decision `denied`
and the reason in `details.error`. A stored value refused for its shape
also names the binding already in place as the previous one. Env-var
names, `op://` references and credential values are never recorded.

#### Upstream method policy

An existing HTTP tool/model binding can restrict Slack-style method names:

```sh
locksmith agent method-policy <public_id> slack-example \
  --allow 'conversations.*,chat.*,reactions.*,files.*,users.*,search.*,pins.*,auth.test' \
  --deny 'admin.*,team.*,users.profile.set,apps.*'
locksmith agent method-policy <public_id> slack-example --clear
```

Each call replaces the entire policy, live. `--allow` and `--deny` accept
comma-separated exact names, `family.*` prefixes or `*`. Matching is case-sensitive;
deny wins. An empty allow list denies everything. At most 256 patterns are accepted,
with method names up to 128 ASCII letters, digits, underscores and dots (no empty
segments). Quote wildcards to keep the shell from expanding them.

With no policy (including after `--clear`), methods remain unrestricted.
A policy belongs to one agent/route binding, survives credential replacement,
and is removed when that binding is deleted. Other bindings are unaffected.
Backend switching is refused while any binding on the route has a policy
(409 `backend_method_policy_present`); the policy and binding remain intact.
See [Route backends](#route-backends).
Policies apply to the literal single method segment after `/api/<route>/`;
encoded aliases, extra slashes and traversal are refused. Query parameters do not
change the selected method. This is a Slack-style method gate, not a general REST
path policy. Requests admitted before a policy change may finish under that snapshot.

Operator API: `PUT /admin/operator/agents/{public_id}/credentials/{registration}/method-policy`
with `{"allow":["chat.*"],"deny":[]}`; `DELETE` clears it. Successful writes return
`registration` and `method_policy` (null when cleared). Invalid patterns return
400 `invalid_method_policy`; missing or non-HTTP bindings return 400
`grant_target_invalid`. Refusals return 403 `method_not_allowed` before credential
resolution or upstream dispatch. `method_policy_changed` operator events record
changes; `method_policy_denied` security events record refusals, attributed to the
agent and route, without credential values.

### `bootstrap` — bootstrap-token management (operator)

For pre-seeding agents that self-register via the bootstrap listener. Omitted
allowlist means no grants. Historical unreviewed tokens cannot enroll; re-mint
with current finite names after upgrade:

```bash
locksmith bootstrap mint [--allowlist X,Y] [--reusable] [--expires-at <unix-secs>]
locksmith bootstrap list
locksmith bootstrap revoke <public_id>
```

| Flag | Description |
|---|---|
| `--allowlist a,b` | Constrains the agent's ACL at register time. |
| `--reusable` | Allow multiple consumes (default: single-use). |
| `--expires-at <secs>` | Unix epoch expiration. |

### `tool` / `model` / `infra` — catalog management (operator)

Three parallel subcommand families. Same shape, different `kind`.

```bash
locksmith {tool,model,infra} list
locksmith {tool,model,infra} get <name>
locksmith {tool,model,infra} put <name> --upstream URL --auth <spec> [opts]
locksmith {tool,model,infra} delete <name>
locksmith {tool,model,infra} enable <name>
```

Catalog reads report `configured`, `activation` (`active`, `pending`, `disabled`)
and `credential_readiness: not_checked`. A saved write whose runtime refresh
fails returns 503 `connection_activation_failed` / CLI exit 1. Inspect the saved
entry before retrying; repair and repeat the intended write or restart normally.
Changing upstream/egress or deleting/recreating a name clears grants and account
selections; disable/re-enable retains them. `delete` on a seeded entry disables
it; on an operator-created entry it hard-deletes. No active entry alone proves an
agent's selected account works.

An invalid tool/model URL returns HTTP 400 `invalid_upstream` / CLI exit 1 before
saving or activation. The existing row, grant and account selection remain
unchanged. See [operator onboarding](../operator/connector-onboarding.md) for seed
validation and compatibility details.

`put` flags:

| Flag | Description |
|---|---|
| `--upstream <url>` | Required base URL. Tool/model require absolute HTTP(S), with no userinfo, query or fragment; localhost/IP/private hosts and path prefixes are supported. Infra retains its existing contract. |
| `--auth <spec>` | Auth shape — see "Auth spec syntax" below. |
| `--egress direct\|proxied` | Whether to route through the egress proxy. Defaults `direct`; native currently requires `direct`. |
| `--timeout-request <secs>` | Per-request timeout. Defaults server-side. |
| `--timeout-idle <secs>` | Per-read idle timeout. Defaults server-side. |
| `--body-limit <bytes>` | Max size of the agent's request body forwarded upstream. A larger body returns 400 `bad_request`. Defaults 10 MiB. |
| `--metadata k=v` | Per-kind metadata. Repeatable. `service=codex\|github\|linear\|slack` names the route's service for agent discovery; see "Route service" below. |
| `--protocol http\|mcp_streamable_http` | Registration protocol; omitted means HTTP, including full replacement updates. Native is tool-only. |
| `--mcp-config-file <path>` | Strict native JSON config (`protocol_version`, optional `allow_private_destination`), required for native. See [native setup](../operator/native-mcp.md). |
| `--metadata-file <path>` | Complete JSON metadata value, replacing existing metadata without merging. Mutually exclusive with `--metadata`. Supports nested `http_service` descriptions. |
| `--description '...'` | Free-form description. |
| `--upstream-ca-file <path>` | PEM trust anchors for this route only (`-` reads stdin). See "Per-route upstream CA" below. |
| `--profile <generic\|openai-codex-responses>` | Request profile: which provider wire behaviour the route gets. See "Route profiles" below. |

`enable` un-disables a previously-deleted seed row.

### Route profiles

A route's profile selects provider-specific wire behaviour. With
`openai-codex-responses`, Locksmith applies the Codex Responses behaviours:
the `ChatGPT-Account-ID` header from the selected OAuth session, the
`/responses` body fix-ups and the required `OpenAI-Beta` and `originator`
headers. With `generic`, it applies none of them.

Without `--profile`, the profile is inferred from the upstream: Codex for a
`/backend-api/codex` upstream, generic otherwise. `get` shows the effective
`profile` and whether it was `explicit` or `inferred` (`profile_source`).
Omitting `--profile` on a later `put` returns the route to inference.
Changing a profile does not change the destination, so grants and account
selections are kept.

```bash
# Codex behaviour for a route whose upstream is an account broker
locksmith model put codex-pool --upstream http://127.0.0.1:43210 \
  --auth bearer=CODEX_POOL_KEY --egress direct --profile openai-codex-responses
```

### Route service

A route's service tells agents which service skill to read. `/tools` and
`/models` list it as `service` with the skill's path as `skill`, for example
`"service": "github", "skill": "/skill/locksmith-github"`. Agents fetch that
skill from `GET /skill/{name}`. An agent's personalized `/skill` gives each such
route a `Service guide` line and inlines the skill once. Model routes appear
there in their own `Model connections` table. See
[Service guides](skill-reference.md#service-guides).

An HTTP route gets its service in one of two ways:

1. **Explicit.** `--metadata service=<name>` sets `metadata.service`. The
   name is one of `codex`, `github`, `linear` or `slack`, and it wins over the
   upstream. Use it for GitHub Enterprise, a broker, or any other host that
   fronts one of these services.
2. **Inferred.** Without it, Locksmith reads the upstream host: `api.github.com`
   is `github`, `slack.com` and `files.slack.com` are `slack`, and
   `api.linear.app` is `linear`. The host must match exactly
   (case-insensitive), with no port. A route with the Codex profile (see
   "Route profiles" above) is `codex`.

Any other route has no service, and its discovery entry has neither key.
Native MCP routes never have one. A `put` whose `service` is any other value,
or that sets `service` on a native MCP route, is refused with HTTP 400
`invalid_metadata` (CLI exit 1), and nothing is saved. The seed catalog is
checked the same way.

```bash
# A GitHub Enterprise route: the upstream host alone would not name GitHub
locksmith tool put github-enterprise --upstream https://github.example.com/api/v3 \
  --auth bearer=GHE_TOKEN --metadata service=github
```

### Route backends

A tool or model route can declare several **backends** (destinations) and
switch between them. Grants stay on the route; account bindings belong to a
backend. Use this to move a route onto an account broker without re-granting
every agent.

```bash
locksmith route backend put codex broker --upstream http://127.0.0.1:43210 \
  --auth bearer=CODEX_POOL_KEY --egress direct
locksmith route backend list codex          # active backend and revision
locksmith route switch codex --backend broker --if-match <revision>
```

- Before its first switch a route has one implicit backend, `primary`: its
  current destination. A switch records the current destination under the
  active backend's name, so `route switch codex --backend primary` goes back.
- Agents keep their grant. Their bindings are stashed with the old backend
  and restored when it becomes active again. An agent with no binding on the
  new backend is refused (403 `tool_not_allowed`, audit
  `account_binding_missing`) until you select an account for it.
- A switch is refused with 409 `backend_method_policy_present` while any
  binding on the route has a method policy, including an empty policy. No
  destination, binding, policy, stash or revision changes. The check runs
  inside the switch transaction, serialized with policy writes. The backend
  stash stores credentials only, so it cannot restore method policies.
  To switch deliberately, clear every policy with `agent method-policy
  <public_id> <route> --clear` first. This removes method restrictions;
  reapply the intended policies to bindings on the destination after switching.
  Routes with no policies keep the usual switch behavior.
- `--if-match` is the route revision from `route backend list`. Editing or
  deleting any backend also moves the revision, so a switch cannot land on
  a destination changed after you read it. A missing revision is 428
  `if_match_required`, one that is not a number is 400 `if_match_invalid`,
  and a stale one is 409 `revision_conflict` and changes nothing.
- `route backend list` and `get` show the active backend as the route
  currently has it, so an edit made with `tool|model put` shows there too.
- Each switch writes a `route_backend_switched` security audit event with
  the upstream, egress and CA fingerprint before and after, and reports
  `profile_before` / `profile_after`. Backend edits write
  `route_backend_put` and `route_backend_deleted`. A route without an explicit
  `--profile` infers it from the new upstream, so set the profile explicitly
  on routes that move to a broker.
- The active backend is edited with `tool|model put` as before: changing
  its upstream, egress or CA still revokes grants and bindings. Changing an
  inactive backend's destination discards only the bindings stashed for it.
- Not switchable (409 `route_not_switchable`): native MCP connections,
  `infra` and definition-pinned routes. OAuth backends are refused (409
  `backend_auth_unsupported`) because OAuth sessions are keyed by route.
  The active backend cannot be replaced, deleted or re-selected (409
  `active_backend`).

### Broker routes

A **broker** is a destination that holds the provider accounts itself and
picks one per request. Locksmith authenticates to it with one route-level
key, names the calling agent, and never sends an agent's own credential.

```bash
locksmith model put codex-pool --upstream http://127.0.0.1:43210 \
  --egress direct --broker \
  --attribution-header x-account-label --health-path /healthz
printf '%s' "$POOL_KEY" | locksmith model set-key codex-pool   # stdin, never argv
locksmith agent set-credential "$AGENT_ID" codex-pool --broker
```

- **Key.** The route's auth is the broker key: `stored_bearer` or
  `stored_header` (sealed with `set-key`, which reads stdin; `--header H`
  sends it in `H` instead of `Authorization: Bearer`), or `op_bearer` /
  `op_header`. A broker `put` without `--auth` keeps the route's key, so
  editing the spec never discards it; a new broker starts with none. The
  key stays only with its destination: a `put` that changes the upstream,
  egress or CA without `--auth` is refused (400 `invalid_broker`), and one
  that races a key change or re-point is refused (409 `broker_key_changed`;
  re-read and retry). `--auth none` clears the key. Without a key every request fails closed
  (503 `credential_unresolved`). Env and OAuth keys are refused (400
  `invalid_broker`).
- **Selection.** Agents select a broker route with `--broker` (stored as
  `{"kind":"broker"}`). It is the only selection a broker route accepts, and
  a broker selection is refused on an ordinary route. An agent granted the
  route but not bound is refused (403 `tool_not_allowed`, audit
  `account_binding_missing`).
- **Identity.** The broker receives the caller's public id in
  `X-Locksmith-Agent` (`--identity-header H` renames it,
  `--no-identity-header` omits it). Any copy the agent sends of the
  configured header or of `X-Locksmith-Agent` is stripped, including when
  the identity is renamed or omitted. The header cannot be a credential
  header (`Authorization`, `X-Api-Key`), the key header, or a reserved
  name (below).
- **Reserved header names.** Hop-by-hop and framing headers (`Host`,
  `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`,
  `Proxy-Connection`, `TE`, `Trailer`, `Upgrade`, `Proxy-Authorization`)
  and the headers Locksmith sets (`OpenAI-Beta`, `originator`,
  `ChatGPT-Account-ID`) are refused as an identity header (400
  `invalid_broker`) and as the credential header of `tool|model set-key
  --header`, `route backend set-credential --header` and the per-agent
  `PUT /admin/operator/agents/{agent}/credentials/{reg}/credential` (400).
  `--header` works the same on any route, broker or not: `tool|model
  set-key --header H` seals the key as `stored_header`, sent as `H: <key>`;
  without it the key is sent as `Authorization: Bearer <key>`.
  The daemon refuses a key no upstream could take intact, whatever the
  client checked (400 `invalid_credential_value` from `set-key` and
  `route backend set-credential`): empty, over 8 KiB, padded, holding a
  control character or non-ASCII, or, sent as a bearer, holding a space.
  The CLI refuses the same values but allows an inner space, since only the
  daemon knows whether the route sends the key as a bearer.
- **Attribution.** `--attribution-header H` copies the broker's response
  header `H` into audit as `details.broker_account` when it is 1-64
  printable ASCII characters without spaces; otherwise audit records
  `broker_account_invalid: true`, as it also does when the broker repeats
  the header (a repeated header names no single account).
  `--attribution-sensitive` records
  `sha256:<hex>` instead. The header still reaches the agent.
- **Health.** `--health-path /p` probes `GET <upstream>/p` with the broker
  key every `--health-interval` seconds (5-3600, default 30), expecting
  `--health-status` (default 200) within 5 s. The probe never follows a
  redirect: a 3xx is the result, so `--health-status 302` can match. A
  probe the broker fails (another status, a timeout or a refused
  connection) is retried 10 s after it started (the 5 s timeout and a
  5 s tick), and the broker counts as down only when two retries in a
  row fail too, so a loaded broker slow for up to about 20 s doesn't
  have its traffic refused. Until then, the route keeps its last recorded
  result: requests still reach the broker (and fail with its own error
  if it is really down), and `get` shows that result. A broker no client may
  reach (`egress_proxy_unconfigured`, `upstream_client_unavailable`) is
  down at once. A down route answers 503 `backend_unavailable` without
  dispatch, until a probe passes. A route not yet probed is admitted.
  Transitions are logged as `broker_down` (warn) and `broker_up` (info),
  and also in the daemon's own log.
  A key that cannot be materialized is not a failed probe: the route is
  not probed, its health stays unknown, `broker_key_unresolved` (warn) is
  logged once, and requests fail on the key (503 `credential_unresolved`).
  These events use the `broker` component of the operational log
  (`GET /admin/operator/logs`). A selection or key failure is reported
  before a down broker. `tool|model get` shows the last probe as
  `health` (`status`, `http_status`, `checked_at`, and on a failure `cause`:
  `unexpected_status`, `unreachable` (any transport error, including an
  egress proxy refusing an HTTPS broker's CONNECT; for an `http://` broker
  the proxy's refusal is a response, so it reads `unexpected_status` with
  the proxy's `http_status`), or `egress_proxy_unconfigured` /
  `upstream_client_unavailable` when the broker cannot be reached under the
  egress settings; `null` before the first). `broker_down` carries the
  `cause` at the transition to down.
  `/readyz` reports `brokers: {up, down, unknown}` counts only, and a down
  broker never fails readiness.
- **Audit.** Proxy rows carry `auth_mode: broker`, `auth_source: broker`,
  `broker_key_mode` (the key's kind, never its value) and
  `backend_kind: broker`.
- An existing route cannot change between broker and ordinary destination
  in place (409 `broker_kind_change`). Declare a broker backend and switch
  to it instead:

```bash
locksmith route backend put codex pool --upstream http://127.0.0.1:43210 \
  --auth none --egress direct --broker
printf '%s' "$POOL_KEY" | locksmith route backend set-credential codex pool
locksmith route switch codex --backend pool --if-match <revision>
locksmith agent set-credential "$AGENT_ID" codex --broker
```

  Upstream bindings are stashed with the old backend and never reach the
  broker. Switching back restores them. `route backend set-credential`
  seals an inactive backend's key and moves the route revision. The active
  backend's key is set with `tool|model set-key`.

### Egress policy

```bash
locksmith egress policy --format json  # mode, hosts and the routes behind each
locksmith egress policy --pipelock     # Pipelock api_allowlist fragment
```

`GET /admin/operator/egress/policy` lists every host that an enabled
`egress: proxied` route reaches, grouped by host and port, with the routes
behind it, plus the effective `egress.mode`. For an OAuth route that
includes the token endpoint of the route and of any agent binding that
selects one. `infra` registrations and a route's inactive backends are
not listed, because nothing reaches them: no current path calls an infra
upstream, and only a route's active backend is used. Regenerate the
allowlist after
`locksmith route switch` (or any route change). The proxy URL is not returned.
If the registrations or the agent bindings can't be read, the request
fails with 503 `registrations_unavailable` or `bindings_unavailable`
rather than returning a partial list.
Use `--pipelock` to generate the egress proxy's allowlist from Locksmith's
routes instead of maintaining it separately. Pipelock enforces that list only with
`mode: strict`; its default `balanced` mode reaches every host not on its
blocklist (see [egress and inspection](../concepts/egress-and-inspection.md)).

### Rate limits

```bash
locksmith rate-limit set openai --rpm 60 --concurrent 4   # route default, per agent
locksmith rate-limit set openai --rpm 600 --agent batch    # one agent's override
locksmith rate-limit list
locksmith rate-limit unset openai --agent batch
```

A limit applies to each agent on the route separately: `--rpm` is a token
bucket of that many requests, refilled continuously over a minute, and
`--concurrent` caps requests in flight, counting a streamed response until
its body ends. An `--agent` row replaces the route default for that agent.
Over the limit the proxy answers 429 `rate_limited` with `Retry-After` in
seconds, before any credential is resolved or anything is sent upstream,
and writes a `rate_limited` security audit row. An agent kept over its
limit gets at most one such row per route a minute for rate refusals and
one for concurrency refusals; each row's `details.suppressed` counts the
refusals of that kind since the previous one. A changed limit starts a
new minute, so its first refusal is recorded. Refusals after the last row
are not recorded, nor are those pending when the route loses its last
limit. Requests without an agent
identity (legacy deployments) are not limited.

Changes apply at once, without a restart, and are audited (`rate_limit_set`,
`rate_limit_deleted`). A changed `--rpm` gives each affected agent a full
bucket. `PUT /admin/operator/rate-limits/{route}` takes
`{requests_per_minute, max_concurrent?, agent?}`; `DELETE` takes `?agent=`.
A zero value returns 400 `invalid_rate_limit`, an unknown route 404
`route_not_found`. Limits apply only to HTTP `model` and `tool` routes
served under `/api`; a native MCP or `infra` registration returns 400
`route_not_limitable`. A limit outlives its route: `list` marks it
`enforced: false` while the route is missing, disabled, or not an HTTP
`model` or `tool`, and it applies again once the route is an enabled one.
A database failure returns 503 `rate_limits_unavailable`. If the change
is stored but the proxy cannot load it, the request returns 503
`rate_limits_not_applied` and the daemon logs an error; the old limits
stay in force until the next change or a restart, though `list` already
shows the stored ones. Buckets are held in memory, so a restart refills
them.

### Route request policy

A tool or model route can carry one **request policy**: the methods and
paths agents may call through `/api/<route>`. Use it to forward only the
part of an upstream API a broad credential reaches.

```bash
# Read-only: GET and HEAD on a few paths, with the owner as a literal segment
locksmith tool request-policy github-checks-example-org \
  --allow 'GET,HEAD /repos/example-org/*/commits/*/check-runs' \
  --allow 'GET,HEAD /repos/example-org/*/check-runs/*/annotations'

# Deny fence: allow everything except a list
locksmith tool request-policy github-api-example-org --allow '* /**' \
  --deny 'DELETE /**' \
  --deny '* /repos/*/*/hooks/**' \
  --deny 'PUT,POST,PATCH,DELETE /repos/*/*/branches/**' \
  --deny '* /repositories/**'

locksmith tool request-policy github-checks-example-org --show
locksmith tool request-policy github-checks-example-org --clear
```

`locksmith model request-policy <name>` takes the same options. Exactly one
of `--allow` (with optional `--deny`), `--show` or `--clear` is required.
Each `--allow` call replaces the whole policy, live, without a restart;
`--clear` removes it, and the route is no longer restricted by a route
policy (a binding method policy still applies). With no policy a
route behaves as before. Quote each rule to keep the shell from expanding
`*`.

**Rules.** `--allow` and `--deny` take `'<METHODS> <PATH>'` and repeat:

- `METHODS` is a comma-separated list of `GET`, `HEAD`, `POST`, `PUT`,
  `PATCH`, `DELETE`, `OPTIONS` (upper case, each at most once), or `*`
  alone for all seven. HEAD is not implied by GET. A request with any other
  method never matches.
- `PATH` is absolute, relative to the route (`/repos/...` matches
  `/api/<route>/repos/...`). Each segment is a literal made of `A-Z a-z 0-9
  - . _ ~` (never `.` or `..`), `*` for exactly one whole non-empty segment,
  or `**`, as the last segment only, for zero or more remaining segments.
  No partial wildcards (`check-*`), no `**` in the middle, no regex.
  Literals match case-sensitively: `example-org` does not match
  `Example-Org`.
- Bounds: `allow` holds at least one rule; `allow` and `deny` together
  hold at most 64; a path is at most 512 bytes and 32 segments. To allow
  nothing, disable the route instead.

A rule that is not exactly one space between its two halves is a usage
error (exit 2) and sends nothing. A rule the daemon refuses (an unknown
method, a bad path, too many rules) returns 400 `invalid_request_policy` /
exit 1, and the stored policy is unchanged.

**Matching.** A request passes only if it matches at least one `allow`
rule and no `deny` rule: deny wins. The query string is not part of the
match. Under a policy, the path after `/api/<route>` must already be
canonical: any `%`-escape, any character outside the set above (`:`, `@`,
`+`, `,`, `=`, a space), an empty, `.` or `..` segment, a trailing slash or
the bare route root is refused, never normalized, so an encoded alias such
as `hook%73` cannot pass a deny rule for `hooks`. As a backstop, the URL
Locksmith would send must have the upstream's origin and exactly the
upstream's base path followed by that raw path; otherwise the request is
refused as `path_not_canonical`. A request carrying
`X-HTTP-Method-Override`, `X-HTTP-Method` or `X-Method-Override` is
refused too, since some upstreams honour them. Header names are compared
case-insensitively with `_` read as `-`, because some servers fold the two
(`X_HTTP_Method_Override` is refused as well). A refused request gets 403
`request_not_allowed` before any rate limit, credential or upstream work,
a `request_policy_denied` security audit row with `details.reason`
(`not_allowed`, `denied_by_rule`, `path_not_canonical` or
`method_override_header`) and an Info line in the operational log (route,
method and reason; never the query or headers). Requests admitted before a
change may finish under the old policy.

**Writing deny rules.** A mid-path `*` matches one segment, so where the
upstream accepts `/` inside a parameter (a branch named `feature/x`), end
deny patterns in `**`: write `PUT,POST,PATCH,DELETE /repos/*/*/branches/**`,
not `.../branches/*/protection`. Allow lists fail safe the other way: an
unexpected depth is refused. The policy sees only the method and path, not
the body. A GraphQL endpoint takes every query and mutation as `POST` to
one path, so a deny fence cannot tell a read from a write there; deny the
endpoint (`--deny 'POST /graphql'`) if the fence must hold. For the same
reason a form field or query parameter that overrides the method
(`_method=DELETE` in a form-encoded `POST` body, or `?_method=DELETE` on
the URL, honoured by some web frameworks) is invisible to the policy: the
query string is not matched either.

**Aliases and case.** Rules match the literal path the agent sends. An
upstream that serves the same resource under a second path, or matches
paths case-insensitively, can be reached around a deny rule that names only
one form. Deny every alias the upstream has. GitHub, for example, serves
repository endpoints under `/repositories/<id>/...` as well as
`/repos/<owner>/<repo>/...`, so a fence on `/repos/...` also needs
`--deny '* /repositories/**'` (the example above). GitHub's pagination
`Link` headers use the `/repositories/<id>` form, so an allow list on
`/repos/...` refuses the next-page link; page with `?page=` on the
`/repos/...` path instead. Allow lists fail closed against aliases; deny
fences do not.

**Composition.** The route policy runs first, then any
[binding method policy](#upstream-method-policy) on the agent's binding;
both must allow, and their codes differ (`request_not_allowed`,
`method_not_allowed`), so audit shows which one refused. The policy belongs
to the route, not to a binding, so it applies to every agent and to
bindings added later. It survives route `put` (upstream, egress, key,
description), disable and enable, key rotation, seed reload, restarts and
[backend switches](#route-backends): unlike a binding method policy it does
not block a switch, and it applies to whichever backend is active. A
`put` that changes the route's protocol away from `http` while it has a
policy is refused (409 `request_policy_present`); clear the policy first.
Deleting an operator-created route removes it, so a recreated route starts
with none. `delete` on a seeded route only disables it, so the policy stays
and applies again after `enable`; clear it first to drop it. The
broker health probe is not an agent request and is not checked.

**Invalid stored policy.** A stored policy that no longer validates fails
closed: every request that passes the grant and binding checks gets 503
`request_policy_invalid`
(audit `details.cause: request_policy_invalid`, an Error operational-log
line), nothing is sent upstream, and the route is left out of `/tools`,
`/models` and `/skill`. `--show` reports `request_policy: null` with
`request_policy_invalid: true`; set or clear the policy to recover.

**Discovery.** Agents see the policy as `request_policy: {allow, deny}` on
the route's `/tools` or `/models` entry, and tool and model routes get a
"Request policy for `<connection>`" subsection in the personalized `/skill` (see
the [skill reference](skill-reference.md#http-operations-and-repair)).

**Admin API.** `PUT`, `GET` and `DELETE
/admin/operator/{tools,models}/{name}/request-policy`. The PUT body is the
policy itself; `deny` may be omitted, and any other field is refused:

```bash
curl -fsS --unix-socket "$LOCKSMITH_SOCKET" -X PUT \
  -H "Authorization: Bearer $LOCKSMITH_OP_TOKEN" -H 'Content-Type: application/json' \
  -d '{"allow":[{"methods":["GET","HEAD"],"path":"/repos/example-org/*/check-runs/*"}],"deny":[]}' \
  http://localhost/admin/operator/tools/github-checks-example-org/request-policy
```

All three answer `{"registration": "<name>", "request_policy": <policy or
null>}`; a `GET` of a stored policy that no longer validates answers
`request_policy: null` with `request_policy_invalid: true`. Clearing a
route with no policy succeeds too. Errors: 400
`invalid_request_policy` (bad JSON or a field of the wrong type, a missing or empty `allow`, an unknown
field at any level, or a rule outside the syntax or bounds), 404 `unknown_name`, 409 `wrong_kind` (a
model under `tools`, a tool under `models`, or an `infra` registration,
which has no agent surface), 400 `request_policy_unsupported` (a native
MCP route, which has no `/api` path), 503 `database_busy` (nothing was
written; retry) and 500 `internal_error` (an unexpected database error). Each PUT and DELETE on a route that exists writes one
`request_policy_changed` operator audit event: `allowed`, or `denied` with
`details.code` when refused. `details.request_policy` holds the rules on a
successful PUT and on one refused after its body validated; it is `null` on
every DELETE, allowed or refused, and on a PUT refused with `wrong_kind` or
`invalid_request_policy`.
Rules hold no credential values.

### Per-route upstream CA

An HTTPS upstream behind a private CA can carry its own trust anchors:

```bash
locksmith model put private-llm --upstream https://192.0.2.5/v1 \
  --auth bearer=PRIVATE_LLM_KEY --upstream-ca-file ca.pem
```

- The route trusts **only** these certificates. Public roots and the
  global `tls.upstream_ca_bundle` are not used for it, and other routes do
  not trust them.
- Any certificate in the file is a trust anchor, so an intermediate alone
  works when the root is unavailable (partial chain). Supply the issuing CA,
  not the server's own certificate.
- The file must hold 1–16 PEM certificates (64 KiB at most) and nothing
  else. The upstream must be `https://` and the route `--protocol http`.
  Anything else returns 400 `invalid_upstream_ca` / CLI exit 1.
- Reads show `upstream_ca: {sha256, certificates}`, never the PEM.
- `put` replaces the whole registration, so repeat the flag on every
  `put`; omitting it removes the CA.
- Changing or removing the CA clears every grant and account binding for
  the route, as an upstream change does. Re-grant and re-bind afterwards.
- Verification is never disabled. A stored CA that cannot be loaded leaves
  the route with no trust anchors, so requests fail (502) instead of
  falling back to public roots.

The optional public `metadata.http_service` member is validated before saving;
malformed descriptions return HTTP 400 `invalid_http_service` / CLI exit 1.
File read/JSON syntax failures are local CLI exit 2. See
[HTTP service authoring](../operator/connector-onboarding.md#publish-a-service-description).

### Auth spec syntax (`--auth`)

| Form | Variant | Effect |
|---|---|---|
| `none` | `AuthSpec::None` | No header injection (operator-stated authless). |
| `header:NAME=ENV_VAR` | `AuthSpec::Header { header: NAME, env_var: ENV_VAR }` | Inject `NAME: <env-var-value>`. |
| `bearer=ENV_VAR` | `AuthSpec::Bearer { env_var: ENV_VAR }` | Inject `Authorization: Bearer <env-var-value>`. |

Per-kind validation:

- `kind=tool` requires `--auth` (use `none` for authless).
- `kind=model` requires `--auth` (`none` accepted for LAN-local models).
- `kind=infra` accepts no `--auth` flag (defaults to `None`).

OAuth shapes (`oauth_pkce`, `oauth_device_code`) come from the seed
catalog — operator overrides are typically just `--upstream` for
host-specific routing. The OAuth credential management itself uses
`locksmith oauth ...`.

### `oauth` — OAuth session management (operator)

The legacy Phase F + Phase G commands below require
`LOCKSMITH_OAUTH_SEALING_KEY` in the daemon's environment. They do not manage
controlled consent accounts.

```bash
locksmith oauth bootstrap <name> [--label <label>] --refresh-token <token>
locksmith oauth bootstrap <name> [--label <label>] --refresh-token-stdin
locksmith oauth device-login <name> [--label <label>] [--replace]   # ChatGPT plan (codex)
locksmith oauth status   <name> [--label <label>]
locksmith oauth revoke   <name> [--label <label>]
locksmith oauth list                                # legacy sessions only
```

`bootstrap` takes a refresh token obtained out-of-band (provider's
own OAuth flow) and registers it with locksmith. Daemon does an
inline first-refresh to verify, then seals refresh + access tokens
in `oauth_sessions` (AES-GCM with `LOCKSMITH_OAUTH_SEALING_KEY`).

`device-login` signs a ChatGPT-plan (codex) session in without a refresh
token ever reaching the operator's shell. It prints a URL and a one-time
code, and waits while you sign in on any browser; the daemon runs OpenAI's
device authorization and the code exchange itself, then stores the session
the same way `bootstrap` does. A session that needs reconnecting (degraded
or refresh pending) is replaced in place, so agent bindings to that label
keep working. A healthy session is replaced only with `--replace`. If the
sign-in succeeds but the first refresh fails, the replaced session is gone
and the label reads `reconnect_required` or absent; run the command again,
which needs no `--replace` either way. Like `bootstrap`, completion warns
when other labels exist under the registration, because one ChatGPT account
signed in under two labels can invalidate the other. Only OpenAI's device
dialect is supported; other registrations get `device_login_unsupported`.
The admin API is `POST /admin/operator/oauth/<name>/device-login?label=`
(body `{"replace": bool}`, returns `attempt`, `verification_url`,
`user_code`, `interval`) and `GET .../device-login/<attempt>`, which polls
once and returns `pending` or `complete` with the session status. Attempts
are held in memory, expire after 15 minutes and do not survive a restart. At most
16 are pending at once (429 `too_many_device_logins`). Revoking the label
ends its pending logins; a revoke that lands while a login's code is being
exchanged fails that login with 409 `revoked_during_login`, publishing nothing.
A login fails with 409 `authority_changed`
before any code is exchanged when its registration, or any agent binding that
selects the label, no longer names the issuer and client it used, so tokens only ever go to the issuer that issued them.
A login or a `bootstrap` also fails with 409 `authority_changed`, storing no
new session, when the serving catalog still shows the registration as infra.

**Phase G — `--label`**: distinguishes multiple sessions under one
registration, defaulting to `"default"`. Use distinct labels (e.g.,
`hermes`, `openclaw`) when bootstrapping per-agent OAuth from
different upstream accounts. Label must be ascii alphanumeric / `-`
/ `_`. Bootstrapping any label (including `default`) when other labels
exist under the same registration emits a single-grant warning — see
[`concepts/per-agent-credentials.md`](../concepts/per-agent-credentials.md).

`status` shows session state (present, label, scope, expires_at,
degraded, audit_session_id). Never leaks tokens.

`revoke` clears local session state. Idempotent. Provider-side
revocation deferred to v1.1+.

`list` enumerates legacy `(registration, label)` sessions across the
deployment. Controlled owner-bound rows are filtered out; legacy status,
revoke and bootstrap refuse those rows.

For the optional owner-bound [controlled](../operator/oauth-consent.md) or
[hosted Linear](../operator/hosted-linear.md) consent profiles, use `oauth connect`,
`oauth attempt-status`, `oauth cancel`, `oauth account-status`,
`oauth refresh` and `oauth disconnect`. Refresh requires `--label` and the current
`--if-match` revision; it is manual and grants no agent access. The [controlled consent guide](../operator/oauth-consent.md)
specifies their flags, owner checks, configuration and local disconnect
precondition. A `connected_unbound` account does not authorize agent calls.

### `audit` — audit log queries (operator)

```bash
locksmith audit query [filters] [--format json]
locksmith audit tail            # streaming follow (post-v2; planned)
```

Filter flags:

| Flag | Description |
|---|---|
| `--since-ms <ms>` | Unix ms epoch (events at or after). |
| `--until-ms <ms>` | Unix ms epoch (events before; exclusive). |
| `--agent <public_id>` | Filter to one agent. |
| `--tool <name>` | Filter to one tool/model name. |
| `--event-class <class>` | `proxy\|operator\|security`. Other values return 400 `invalid_event_class`. |
| `--decision <d>` | `allowed\|denied\|error`. Other values return 400 `invalid_decision`. |
| `--limit <n>` | Default 100. |
| `--offset <n>` | Default 0. |

### `export` — operator-visible state snapshot (UC-10)

```bash
locksmith export agents --format json   # snapshot of agent records
```

`agents` is the only export.

Useful for backup or migration scripts.

### `mtls` — mTLS-related operations (M6)

```bash
locksmith mtls revoke <serial> --blocklist-path <path> [--reason '...']
locksmith mtls list-blocklist --blocklist-path <path>
locksmith mtls crl-status
```

`revoke` appends a hex cert serial (case-insensitive) to the local emergency
blocklist file; `--reason` is written as a `# comment` line above it.
`list-blocklist` prints the serials in that file. Both edit or read the file
directly and do not contact the daemon. `--blocklist-path` must match
`listen.mtls.blocklist_path` (agent listener) or
`listen.admin_https.mtls.blocklist_path` (operator certificates on admin HTTPS); the daemon picks up changes on its next reload
poll.

`crl-status` does not contact the daemon and reports no CRL state. Read CRL
state from the daemon log (`CRL applied`, `CRL refresh failed; prior snapshot
retained`, `CRL refused` lines) and from `mtls-crl-cache.pem`, the last good
CRL, stored beside the database file (`admin-mtls-crl-cache.pem` for admin HTTPS).

### Self-service (agent token required)

```bash
locksmith status                            # show your agent's state
locksmith rotate [--current-secret <secret>]  # rotate your bearer
```

These don't need an operator token — they take the agent's bearer
from `LOCKSMITH_AGENT_TOKEN`.

An agent can also remove itself, with no CLI command, through
`POST /admin/agent/deregister` on its own bearer: 204, the same revocation
as `agent revoke`, audited as `agent_deregister`. Its bearer then gets 401.

## Exit codes

Per SPEC §4.7.2:

| Code | Meaning |
|---|---|
| 0 | Success. |
| 1 | Generic, transport or other server error (including HTTP 5xx). |
| 2 | Usage error (missing flag, bad input). |
| 3 | Authentication / authorization error (missing credentials or HTTP 401/403). |
| 4 | Not found (HTTP 404). |
| 5 | Conflict (HTTP 409), or offline migration drift. |

## Common workflows

### First-time deploy (standalone)

```bash
locksmith bootstrap-operator --name dev > operators.yaml
locksmithd --config config.yaml &
export LOCKSMITH_OP_TOKEN=lkop_...
locksmith agent register --name dev-agent --allowlist anthropic
```

### Daily ops

```bash
# What's registered?
locksmith model list
locksmith tool list

# Who's calling what?
locksmith audit query --since-ms $(($(date +%s) * 1000 - 3600000))

# Who's getting denied?
locksmith audit query --decision denied --since-ms $(($(date +%s) * 1000 - 86400000))
```

### Agent rotation

```bash
locksmith agent revoke <old_public_id>
locksmith agent register --name <name> --allowlist <list>
# Distribute new bearer to the agent host.
```

### Tool override

```bash
locksmith model put lmstudio --upstream http://lmstudio.example.com:1234 --auth bearer=LM_STUDIO_API_KEY
```

### OAuth bootstrap

```bash
# After provider's own OAuth flow gives you a refresh token:
locksmith oauth bootstrap codex --refresh-token "$REFRESH_TOKEN"
locksmith oauth status codex
```

## See also

- [getting-started.md](../development/getting-started.md) — first-contact recipe.
- [architecture.md](../architecture.md) — the full arc42 architecture document.
- [architecture.md](../concepts/architecture.md) — user-level view: what the daemon does on each
  request.
- [`agents/`](../agents/) — wiring agents (hermes,
  openclaw) at the wire level.


## Offline account-binding migration

`locksmith migrate-bindings preview --grants --database EXISTING_DB [--legacy-config YAML]`
prints a deterministic reference-only JSON plan. Review it privately and change
only `selected` flags on desired binding proposals and reviewed finite `grants`
rows. A review-only or empty-grant apply can insert zero bindings. Without
`--grants`, the account-only format does not review historical policy. Then run
`locksmith migrate-bindings apply --database EXISTING_DB --plan REVIEWED_JSON`
with the same optional `--legacy-config`. The daemon must be stopped for cutover;
back up SQLite safely, including committed WAL contents. No operator token,
credential resolution, file import or remote API is used. Relevant drift returns
exit 5 with no partial changes; an unchanged repeat inserts zero rows.

See the [migration procedure](../concepts/migrating-account-bindings.md) for backup,
review, unavailable-source handling, verification and rollback consequences.

## Offline stored-credential re-key

`locksmith rekey-credentials --database EXISTING_DB --old-key-file FILE --new-key-file FILE`
reseals every stored credential value under a new credential sealing key in one
transaction and prints `{"rekeyed":N}`. Stop the daemon and back up first, and run
it as the daemon's user. Each key file holds one base64 key and must be mode 0600
or 0400. Exit 2 means unusable input (a missing or open-permission key file, an
invalid key, or the same key twice). Exit 1 means the run failed: a wrong old key
says `nothing was changed`; any other exit-1 message is a database error, such as
a missing or locked database, to read before retrying. No operator token is used. Then start the daemon with
`LOCKSMITH_CREDENTIAL_SEALING_KEY` set to the new key. See
[sealed-state recovery](../operator/sealed-state-recovery.md).

For a runnable local setup see [getting started](../development/getting-started.md). Execute
the [saved cutover smoke](../development/explicit-account-bindings-smoke.md)
to verify daemon/CLI setup, selection, clear/repair and offline migration.

## Native fixed context and diagnosis

`tool mcp review CONNECTION --agent AGENT_ID --file PATH` accepts optional fixed
nonsecret `context` in its strict JSON request. Saving a review grants nothing.
`tool mcp show` and `agent mcp-grants show` return safe current-state diagnosis
without network requests. See [review, repair and downgrade limits](../operator/native-context.md).

Native `tool put --mcp-config-file` accepts optional `compact:true` (default false).
Configure before grants: changing MCP config clears connection/bootstrap scopes,
selections, observations, reviews and tool grants. See [compact MCP](../agents/compact-mcp.md)
for the complete agent contract and actual prior-daemon startup cost.

Native MCP configuration may explicitly set `contract_policy:"finite-v2"`.
Eligible definition promotion accepts `--contract-policy finite-v2` and repeatable
`--selected-tool NAME` (manual configuration uses `selected_tools`); changing an
active pin requires deactivation and deliberate repair. The review JSON must
repeat the policy. Open-empty input requires `input_restriction:"empty-arguments"`;
input objects that leave `additionalProperties` unset require
`input_restriction:"closed-objects"`.
See [exact policy, projection and old-reader limits](../operator/native-contract-policy.md).

### Confidential OAuth client custody

See [Slack OAuth](../operator/slack-oauth.md) for `oauth client set --secret-stdin`,
`oauth client status`, and `oauth client retire`. All require the connection name,
`--profile` and `--client-generation`. Set seals a new immutable owner generation;
reads never reveal the value. Slack `oauth connect` requires explicit
`--scopes search:read.public,channels:history`.

## Slack workspace check

Create a Slack HTTP tool route with `tool put slack-example --upstream
https://slack.com/api --auth none --broker --slack-team-id T0123456789` (choose
`--egress direct` or configure the egress proxy). The declaration is stored as
`metadata.slack_team_id`; the operator API accepts that same metadata string.
Only HTTP tools accept it. Team ids start with `T`, followed by uppercase
letters or digits, with a total length of 2–64 characters.

Before `tool set-key` or `agent set-credential --stored-bearer-stdin` seals a
value on that route, Locksmith sends `POST <upstream>/auth.test` with the value
as a bearer. Supply it on stdin only. Each replacement repeats the check live,
without restarting the daemon. `ok:true` and the exact expected `team_id` are
required. A mismatch returns 400 `slack_workspace_mismatch`, naming the expected
and actual team ids; no key is stored or replaced. An unsuccessful, malformed,
missing-team, oversized, redirecting or unreachable reply returns 502
`slack_workspace_check_failed`, with no provider text. Checks have a five-second
request deadline and a 16 KiB response limit. They use the route's egress and CA
settings, never follow redirects and never retry. Custom-header keys are refused
on workspace-declared routes. Neither the value nor provider error text appears
in the response, audit or operational log.

The declaration is immutable: repeat it on subsequent full `tool put` writes.
Removing, adding or changing it on an existing route is refused; create a new
route and seal its keys instead. This prevents changing the workspace beneath
already accepted credentials. A concurrent route edit invalidates an in-flight
credential write. A refused replacement leaves the prior key usable.

Routes without the declaration retain offline credential ingestion. This check
covers sealed-value ingestion, not OAuth or environment/1Password references;
it does not constrain where an operator can point the upstream. Use it on the
Slack Web API route, not the Socket Mode `xapp-` route or file-download route.


| Credential path on a declared route | Result |
|---|---|
| `tool set-key` / route credential PUT, bearer value | `auth.test` before storage; replacement repeats the check |
| `agent set-credential --stored-bearer-stdin` / binding credential-value PUT | `auth.test` before storage; transaction compares route snapshot |
| `agent set-credential --stored-bearer-ref` / `StoredBearer{secret_ref}` selection (including live-reference mode) | 400 `slack_workspace_selection_unsupported`; a live reference is not workspace proof |
| `StoredHeader` reference selection | 400 `slack_workspace_selection_unsupported` |
| Custom-header value ingestion, explicit or inherited | Refused; only bearer values can be verified for this contract |
| Explicit stored auth in route PUT | 400 `invalid_metadata`; use `tool set-key`. A broker edit omitting auth may retain its existing checked key only with unchanged destination and a transactional key comparison |
| `route backend set-credential` / `PUT /admin/operator/routes/{route}/backends/{backend}/credential` | 409 `slack_workspace_backend_unsupported`; nothing stored |
| `route switch` / switch API | 409 `slack_workspace_backend_unsupported`, including preexisting backend keys or bindings; no activation or revision change |
| Environment, 1Password and OAuth references | Existing exclusions unchanged; no new workspace check |

Backend declarations may still be managed, but cannot be activated on a declared
route. Reference selections and backend operations refuse locally without an
`auth.test` call. Use the value-ingestion paths to install or rotate a verified
bearer. Routes without `slack_team_id` keep every path's existing behavior.
