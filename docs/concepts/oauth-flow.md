# OAuth flow

How OAuth-flow providers (codex, copilot, anthropic-oauth,
google-gemini-cli, qwen-cli) work end-to-end through locksmith — from
operator bootstrap, through token refresh, to the per-request hot
path. Phase F shipped the substrate; Phase G added per-agent labels;
Phase G2 added codex-specific header injection.

## Why OAuth differs from API-key auth

Static API keys (Anthropic, OpenAI, Tavily, GitHub PAT, ...) are
operator-provided once and live until rotated. OAuth-flow auth needs
five things static keys don't:

1. **An interactive bootstrap.** PKCE redirect or device-code poll
   loop, completed by a human in a browser.
2. **Two tokens, not one.** A long-lived refresh token, plus a
   short-lived access token (typically 1 hour) backed by it.
3. **Refresh-ahead-of-expiry.** Background task must rotate the
   access token before it expires; a refresh failure is an operational
   event.
4. **Encrypted at-rest storage.** Refresh tokens persist across
   daemon restarts; cleartext on disk is unacceptable.
5. **Provider-specific upstream signaling.** Some providers (codex)
   need extra request headers derived from the access-token JWT.

Locksmith owns all five. Agents see plain HTTP — `POST
/api/codex/responses` with their locksmith bearer — and never touch
refresh tokens, expiry timers, or provider-specific JWT claims.

## The shapes

`AuthSpec` has two OAuth variants:

```rust
AuthSpec::OauthPkce {
    client_id: String,
    redirect_uri: String,        // typically http://127.0.0.1:<port>/callback
    scopes: Vec<String>,
    auth_url: String,
    token_url: String,
    session_label: Option<String>, // binding requires Some(nonempty), even default
}

AuthSpec::OauthDeviceCode {
    client_id: String,
    scopes: Vec<String>,
    device_url: String,
    token_url: String,
    session_label: Option<String>, // binding requires Some(nonempty), even default
}
```

Why two variants instead of one with a flow discriminator: the two
flows have materially different first-time-auth mechanics (PKCE needs
a redirect_uri and code-verifier exchange; device-code needs a polling
loop on a user_code), so unifying them under one variant means every
caller checks the flow type before using fields. Two variants keep the
type system honest. See [ADR-oauth-credentials](../adr/oauth-credentials.md).

Catalog assignment (which provider uses which flow) is in the seed
catalog at `seed/catalog.yaml`:

| Provider | Flow | What it backs |
|---|---|---|
| `codex` | device-code | OpenAI ChatGPT Plus / Pro / Teams plan auth (`/backend-api/codex/responses`) |
| `copilot` | device-code | GitHub Copilot |
| `anthropic-oauth` | PKCE | Anthropic Console (alternative to the static API key) |
| `google-gemini-cli` | PKCE | Google Gemini CLI |
| `qwen-cli` | device-code | Qwen CLI |

`client_id`s are public per the OAuth spec and ship in the seed
catalog; only the refresh token (per-installation) is sensitive.

## Storage

Refresh tokens live in the `oauth_sessions` SQLite table, sealed with
AES-GCM:

```sql
CREATE TABLE oauth_sessions (
    incarnation                INTEGER PRIMARY KEY AUTOINCREMENT,
    refresh_pending            INTEGER NOT NULL DEFAULT 0 CHECK(refresh_pending IN (0,1)),
    token_version              INTEGER NOT NULL DEFAULT 0 CHECK(typeof(token_version) = 'integer' AND token_version >= 0),
    name                       TEXT NOT NULL,
    session_label              TEXT NOT NULL DEFAULT 'default',  -- Phase G
    refresh_token_ciphertext   BLOB NOT NULL,
    refresh_token_nonce        BLOB NOT NULL,                    -- 12-byte AES-GCM nonce
    access_token_ciphertext    BLOB,                             -- nullable; populated after first refresh
    access_token_nonce         BLOB,
    access_token_expires_at    INTEGER,                          -- Unix seconds
    scope                      TEXT NOT NULL DEFAULT '',
    degraded                   INTEGER NOT NULL DEFAULT 0,
    account_id                 TEXT,                             -- Phase G2; extracted from JWT
    created_at                 INTEGER NOT NULL,
    updated_at                 INTEGER NOT NULL,
    UNIQUE (name, session_label)
);
```

The sealing key (32 bytes, base64) is supplied via the
`LOCKSMITH_OAUTH_SEALING_KEY` env var at daemon startup. Operators
generate one at install time and store it in their existing
sealed-creds infrastructure (Keychain on macOS, systemd-creds on
Linux). The daemon decrypts the env-supplied key once at startup,
never logs it, and zeroizes it on drop.

If `LOCKSMITH_OAUTH_SEALING_KEY` is not set, the OAuth admin routes
are not mounted and proxy calls to OAuth registrations return 503
`oauth_sealing_key_unset`. See [ADR-oauth-credentials](../adr/oauth-credentials.md).

## Operator workflow: bootstrap

Bootstrap is the one-time, human-in-the-loop step that mints a refresh
token and seals it into `oauth_sessions`. v1.0 ships
"refresh-token-handoff" mode: operator obtains a refresh token via the
provider's own CLI/flow and hands it to locksmith.

### codex (OpenAI ChatGPT subscription)

The simplest path is a device login run from the operator CLI. No refresh
token passes through your shell, and it is also how to reconnect a session
whose status shows `reconnect_required`:

```bash
locksmith oauth device-login codex --label default
# Open https://auth.openai.com/codex/device and enter the code shown.
```

The manual handoff below still works:

```bash
# 1. Install OpenAI's codex CLI on a machine with a browser.
npm install -g @openai/codex
codex login                       # opens browser, completes OAuth dance,
                                  # writes ~/.codex/auth.json

# 2. Use a permission-restricted refresh-token file obtained from that
# provider flow. Do not echo the token or put it in shell arguments.
# 3. Hand it to locksmith under an explicit label (operator-authenticated).
locksmith oauth bootstrap codex --label default --refresh-token-stdin < codex-rt.txt

# 4. AGENT_ID is the public_id returned by agent register, not the name.
locksmith agent credentials list "$AGENT_ID"
locksmith agent set-credential "$AGENT_ID" codex --oauth-session default
```

A successful bootstrap exchange:

1. POSTs to OpenAI's token endpoint with `grant_type=refresh_token` —
   this both validates the token and mints a fresh access token.
2. Decodes the access token's JWT payload, extracts
   `https://api.openai.com/auth.chatgpt_account_id` (Phase G2).
3. Seals refresh + access tokens with AES-GCM and writes the
   `oauth_sessions` row.
4. Emits `oauth_bootstrap_complete` audit event.

Bootstrap stores session custody; it does not authorize any agent to use it.
Only an ACL-eligible agent with an explicit nonempty label selection can call
`/api/codex/...`. Even `default` must be selected literally. The CLI copies the
registration's full OAuth mechanism/client/endpoints/scopes (and redirect URI
for PKCE) into that binding; an API binding must supply all those fields plus
`session_label`. Empty placeholders do not inherit the registration metadata.
Refresh uses consistent selected metadata; the agent sees only its bearer.

### Other providers

Same shape: get the refresh token via the provider's own CLI/flow,
hand it to locksmith. Then explicitly bind each intended agent as above;
these bootstrap commands alone do not grant proxy use.

```bash
# anthropic-oauth — Claude Code CLI minting flow
locksmith oauth bootstrap anthropic-oauth --label default --refresh-token-stdin < anthropic-rt.txt

# copilot — GitHub Copilot CLI flow
locksmith oauth bootstrap copilot --label default --refresh-token-stdin < copilot-rt.txt

# google-gemini-cli — Gemini CLI flow
locksmith oauth bootstrap google-gemini-cli --label default --refresh-token-stdin < gemini-rt.txt

# qwen-cli — Qwen CLI flow
locksmith oauth bootstrap qwen-cli --label default --refresh-token-stdin < qwen-rt.txt
```

For these routes, Locksmith drives one sign-in itself: `locksmith oauth device-login`, for
the ChatGPT-plan Codex device-code dialect only (above). It runs no PKCE
browser flow for these routes. Every other provider's refresh token comes
from that provider's own tool and is handed over with `bootstrap`. See
[ADR-oauth-credentials](../adr/oauth-credentials.md).

## Operator workflow: status / revoke

A durable pending refresh refuses proxy use and automatic retries, including
unexpired old access. Inspect `refresh_pending`/`reconnect_required`; use fresh
provider credentials after explicit local revoke. See [recovery and 0013 upgrade](../operator/oauth-recovery.md).


```bash
locksmith oauth status codex --label default
# name: codex
# session_label: default
# present: true
# degraded: false
# refresh_pending: false
# reconnect_required: false
# scope:
# created_at: 1778197479
# updated_at: 1778197479
# access_token_expires_at: 1779061478
# audit_session_id: b05ad1526f4d238f

locksmith oauth revoke codex --label default  # clears local state; provider-side
                                  # revoke not yet propagated (v1.1)
```

`audit_session_id` is the SHA-256 of `name:session_label:created_at`, truncated to
16 hex chars. Stable across access-token refreshes, different per
bootstrap. Use it to correlate `proxy_request` audit rows with the
session that produced their token. See [ADR-oauth-credentials](../adr/oauth-credentials.md).

## Per-agent OAuth (Phase G — session labels)

A single registration can hold N OAuth sessions, one per
`session_label`. Used to give agents distinct upstream identities:

```bash
# Each agent owner runs codex login under their own ChatGPT account
# and produces a distinct refresh token.
locksmith oauth bootstrap codex --label hermes   --refresh-token-stdin < hermes-rt.txt
locksmith oauth bootstrap codex --label openclaw --refresh-token-stdin < openclaw-rt.txt

# Use public_id values returned by each agent register command.
# Explicit bindings pin each agent to the intended label.
locksmith agent set-credential "$HERMES_AGENT_ID" codex --oauth-session hermes
locksmith agent set-credential "$OPENCLAW_AGENT_ID" codex --oauth-session openclaw
```

Each agent's request resolves the right session by `(name,
session_label)`. See [`per-agent-credentials.md`](per-agent-credentials.md)
for the full operator surface.

Bootstrap without `--label` addresses `"default"`, but authenticated proxy
use still requires an explicit `--oauth-session default` selection. Unbound
agents deny with 403 and audit `account_binding_missing`. Use the
[reviewed migration](migrating-account-bindings.md) for legacy users.

## The single-grant trap

Some providers invalidate an older refresh grant when the same account
reauthorizes the same client. Labels alone do not establish distinct accounts
or independent grants. When agents intentionally share an account, select the
same label with identical complete provider metadata. Verify grant policies
with the provider; the synthetic local tests do not prove provider behavior.

`locksmith oauth bootstrap` warns at the time of the trap. When you
bootstrap any label, including `default`, and other labels already exist
for the same registration, the response includes a `warnings` field:

```json
{
  "name": "codex",
  "session_label": "hermes",
  "warnings": [
    "Registration `codex` already has session label(s): default. \
     If those sessions point at the same upstream account as label \
     `hermes`, the provider has likely invalidated the prior refresh \
     tokens (single-grant OAuth policy on OpenAI ChatGPT, GitHub, \
     Google, etc.). Per-agent OAuth requires distinct upstream \
     accounts; see concepts/per-agent-credentials.md."
  ]
}
```

The warning is advisory — bootstrap still succeeds. Operators
deliberately running two upstream accounts (one per agent) can
ignore it. Operators who didn't realize the trap exists get a chance
to step back.

## Refresh task

The owned background task wakes every 30 seconds and selects non-degraded,
non-pending sessions whose access expiry is within 300 seconds. It refreshes a
session only when its registration is active and at least one agent has
selected that registration and label; all such selections must carry identical
provider metadata, or the refresh is skipped with a warning. A bootstrapped
session that no agent has selected is not refreshed in the background. It
rechecks the current row under the same per-label lock used by bootstrap and
inline refresh.
No transaction spans provider I/O. Shutdown cancels current OAuth scopes and
joins them before the daemon releases database ownership.

Every token call (bootstrap, device login, inline and background refresh)
takes the route's egress, as the route's own traffic does: see
[egress modes](egress-and-inspection.md#egress-modes). Token calls never
follow a redirect. When a `proxied` route has no usable egress, bootstrap
and device login answer 503 `egress_proxy_unconfigured` and leave no
session row (bootstrap reads the token endpoint and the egress from one
serving registration), an inline refresh answers the same, and the
background task skips the session with a warning without degrading it.

### Refresh failure

Before sending, a short transaction commits `refresh_pending=1` against the
current incarnation/version. Only the same attempt's complete, committed token
pair clears that flag. A rejected response, timeout, failed write or process
loss leaves uncertainty; a separate degradation write is not needed for refusal.
The background task and restart do not retry it. Even an unexpired old access
token is unavailable. Status/list show `refresh_pending` and
`reconnect_required`; subsequent proxy calls return 503 `oauth_reconnect_required`.

Inspect status, revoke the local selected session, and bootstrap with freshly
issued credentials. Revoke does not undo provider effects or revoke its grant.
See [recovery, upgrade and provider limits](../operator/oauth-recovery.md).
Full AGENT-205/live-provider acceptance remains separate from local recovery.

## Per-request hot path

When an agent calls `/api/codex/responses` (or any OAuth-backed
provider), `proxy::proxy_handler` does this:

1. **Resolve target.** Look up the `codex` registration in the
   in-memory catalog cache after authenticating and checking ACL policy.
   Require an explicit binding: missing → 403 `tool_not_allowed` with audit
   `account_binding_missing`, before token exchange or upstream dispatch.
   The selected AuthSpec supplies the mechanism, full provider metadata and
   nonempty label. No registration template or alternate label is used.
2. **Resolve OAuth token.** `resolve_oauth_token` calls
   `OauthSessionRepository::get(name, session_label)`:
   - Inconsistent/unavailable selected metadata → safe 503 before token exchange,
     even for a cached token. All bindings sharing a registration/label must agree.
   - Session missing → 503 `oauth_session_missing`.
   - Session pending → 503 `oauth_reconnect_required`, even if old access is unexpired.
   - Session degraded → 503 `oauth_refresh_failed`.
   - Sealing key unset → 503 `oauth_sealing_key_unset`.
   - Access token expired → inline refresh under the
     `RefreshLockMap` mutex; success returns the fresh token,
     failure returns 503 and a committed pending claim remains unavailable.
   - Otherwise return `ProxyAuth::Oauth { access_token,
     oauth_session_id, account_id, ... }`.
3. **Strip agent-supplied auth headers.** Drop any
   `Authorization` / `x-api-key` / target-defined auth header that
   the agent may have set, even when the registration says
   `auth: none`. Defense against agent override.
4. **Inject upstream credentials.** `Authorization: Bearer
   <access_token>`.
5. **(Phase G2) Inject `ChatGPT-Account-ID` for codex.** When the
   route's effective profile is `openai-codex-responses` (set with
   `--profile`, or inferred from an upstream URL containing
   `/backend-api/codex`, case-insensitive), add
   `ChatGPT-Account-ID: <account_id>` from the session row.
   Skipped silently for sessions without an account_id (non-codex
   OAuth providers don't use this header). An agent's own
   `ChatGPT-Account-ID` is dropped on codex routes, so the upstream
   sees the session's value or none.
6. **Route via egress.** Direct or through Pipelock per the
   registration's `egress` field.
7. **Apply response controls.** Optional size cap, content-type
   allowlist, regex redaction (audit logs hashes only, never
   cleartext).
8. **Audit.** One `proxy_request` event per call, with
   `details.auth_mode = "oauth_pkce" | "oauth_device_code"`,
   `details.oauth_session_id = <stable-16-hex>`,
   `details.oauth_session_label = <label>`,
   `details.auth_source = "agent_override"` for authenticated selected calls.

## The codex special case (Phase G2)

OpenAI's ChatGPT plan auth — the `/backend-api/codex/responses`
endpoint that backs codex CLI's Responses API — requires **two**
pieces of identifying information per request:

1. `Authorization: Bearer <access_token>` — proves the JWT bearer.
2. `ChatGPT-Account-ID: <uuid>` — selects which ChatGPT account /
   workspace the request hits (relevant when one user has access to
   personal + Teams + enterprise workspaces).

The `account_id` lives **inside** the access token's JWT payload,
at:

```
payload["https://api.openai.com/auth"]["chatgpt_account_id"]
```

Native codex CLI extracts it from its own `auth.json`. Both
hermes-agent and openclaw can do the same when they hold the JWT
themselves — but when proxied through locksmith they only see the
locksmith bearer (`lk_<public_id>.<secret>`), which is not a JWT.
Locksmith owns the JWT, so locksmith owns the header.

Locksmith does this transparently:

1. **At bootstrap and every refresh** —
   `oauth::jwt::extract_chatgpt_account_id(access_token)` decodes
   the JWT payload (no signature check — the provider verified it
   when minting; we trust data we sealed ourselves) and returns
   the `chatgpt_account_id` claim. The value is stored in
   `oauth_sessions.account_id`.
2. **On the proxy hot path** — when the route's effective profile is
   `openai-codex-responses` (set with `--profile`, or inferred from an
   upstream URL containing `/backend-api/codex`) and the
   session has a non-null `account_id`, locksmith adds the header
   before sending the request.

Both steps fail silently for non-JWT tokens (other OAuth providers
whose access tokens aren't JWTs, or whose JWT payload doesn't
include the OpenAI-specific namespace). The header is never added
to non-codex requests, so other OAuth providers are unaffected.

A route without an explicit profile infers it with this rule; an
explicit `--profile` overrides it either way (for example a broker URL
set to `openai-codex-responses`, or a codex URL set to `generic`).
The matcher is intentionally substring rather than hostname-equal
so test fixtures can use `<mock-server>/backend-api/codex` and
exercise the same code path that production uses against
`https://chatgpt.com/backend-api/codex`. Wire-format details and
test scenarios live in `tests/phase_f_oauth_proxy_test.rs` (the
`g2_*` tests).

### Why not let agents inject the header?

Agents proxied through locksmith never see the access-token JWT —
they only see the locksmith bearer (which is not a JWT). They have
no way to derive `account_id` themselves. Pushing the responsibility
to agents would mean either:

- Letting agents request the access token from locksmith (defeats
  the trust boundary — locksmith exists so agents *don't* hold
  upstream credentials), or
- Letting agents pass through their own `ChatGPT-Account-ID`
  header (agents could spoof another ChatGPT account; locksmith
  has no way to validate).

Locksmith holds the JWT, so locksmith holds the header.

### What happens for native codex CLI usage

Same flow, different actor. Native codex CLI sees the JWT
directly (it minted it, owns the refresh token, refreshes it
itself). When you `codex login`, the CLI writes
`~/.codex/auth.json` with both tokens, decodes the JWT to get
`account_id`, and adds the header on every Responses API call.
Locksmith's contribution is replicating that behavior so an agent
proxied through locksmith doesn't need to be a JWT-aware OAuth
client itself.

## Audit fields

Every proxy_request audit row for an OAuth-backed call carries:

| Field | Meaning |
|---|---|
| `auth_method` | `bearer` / `mtls` — how the **agent** authenticated to locksmith. |
| `details.auth_mode` | `oauth_pkce` / `oauth_device_code` — how locksmith authenticated to the **upstream**. |
| `details.oauth_session_id` | Stable 16-hex identifier per `(name, session_label, created_at)`. |
| `details.oauth_session_label` | The label resolved (Phase G). |
| `details.auth_source` | `agent_override` for an authenticated explicitly bound call; no default fallback. |

Audit grep recipes:

```bash
# Every OAuth call in the last 24h, grouped by session:
locksmith audit query --since-ms $(($(date +%s) * 1000 - 86400000)) \
                      --format json \
    | jq '.[] | select(.details.auth_mode | startswith("oauth_")) |
                {tool, agent_name, session: .details.oauth_session_id}'

# Sessions by label for codex:
locksmith audit query --tool codex --since-ms ... --format json \
    | jq '.[] | {agent: .agent_name, label: .details.oauth_session_label}'
```

## Trust boundary

| Held by | Lives where | Touches what |
|---|---|---|
| Refresh token | `oauth_sessions.refresh_token_ciphertext` (sealed) | provider's `token_url` (refresh) |
| Access token | `oauth_sessions.access_token_ciphertext` (sealed) | upstream API requests |
| Account ID (codex) | `oauth_sessions.account_id` (cleartext, JWT-derived) | `ChatGPT-Account-ID` header on `/backend-api/codex` |
| Locksmith bearer | Agent host (`~/.hermes/locksmith.token`) | only locksmith |
| Sealing key | `LOCKSMITH_OAUTH_SEALING_KEY` env var | only the daemon process |

Agents never see refresh tokens, access tokens, account IDs, or the
sealing key. Operators with admin UDS access can read sealed
ciphertext from the DB but not the cleartext (sealing key isn't
exposed via the admin surface). Sealing key compromise + DB
compromise together would expose tokens; either one alone is not
sufficient.

## Codex Responses API body fixup (Phase G3)

OpenAI's `/backend-api/codex/responses` endpoint also requires three
specific body fields that generic OpenAI-compatible clients don't
necessarily set. Native codex CLI sets them because it's
codex-aware; agents that send the more general `openai-responses`
shape miss them and get **400** from chatgpt.com.

The three required fields:

| Field | Required value | Why |
|---|---|---|
| `store` | `false` | Codex rejects `true` — server-side storage isn't supported on this endpoint. |
| `stream` | `true` | The endpoint is fundamentally streaming; `false` is rejected. |
| `instructions` | non-empty string | Codex requires a system-prompt analog. |

Phase G2 owns the codex *header*. Phase G3 owns the codex *body
fields*. Same trust-model premise: locksmith encodes upstream-
specific behavior so agents can stay generic.

### How it works

When the request matches **both** predicates:

1. The route's effective profile is `openai-codex-responses`: set
   with `--profile`, or inferred from the same case-insensitive
   `/backend-api/codex` substring match as G2.
2. The request path ends with `/responses` (case-insensitive
   suffix). Other codex endpoints — sessions, model info — pass
   through untouched.

…locksmith inspects the JSON body and applies these rules:

- `store` → forced to `false` (overridden if the agent set `true`,
  added if missing). Audit records this as a `fields_overridden`
  or `fields_added` entry.
- `stream` → forced to `true` (same shape).
- `instructions` → **inject if missing**, **preserve if set**.
  Default text: `"You are a helpful assistant."` Agents that supply
  their own instructions get them through unchanged.

Body parsing is tolerant: non-JSON bodies, malformed JSON, JSON
arrays, JSON null all pass through unchanged (codex itself will 400
on malformed bodies — that's the right error for the agent to see).

### Size cap

The fixup has no cap of its own. It applies to any `/responses` body
the route accepts, up to the route's `body_limit_bytes`: 50 MB for the
shipped `codex` registration, and 10 MiB for a route that sets none
(change it with `tool put --body-limit`). Before 3.0.0 it had a smaller
fixed cap, which real Codex sessions with long histories exceeded
(AGENT-248). Only the top-level fields are parsed; everything nested,
such as the conversation history, is forwarded exactly as sent, so the
fixup holds little more than the body itself in memory.

A body over the route's limit returns **413 Payload Too Large**, and
nothing is sent upstream:

```json
{
  "error": {
    "type": "payload_too_large",
    "code": "codex_body_too_large",
    "message": "Codex request body exceeds the route's 10485760 byte limit"
  }
}
```

Locksmith reads the whole body before it forwards anything, so an agent
that disconnects part way through an upload gets nothing sent upstream.
The request is audited as `request_body_read_error`.

### Audit

When fixup happened, the `proxy_request` audit row carries
`details.codex_body_fixup`:

```json
"details": {
  "auth_mode": "oauth_device_code",
  "oauth_session_id": "...",
  "codex_body_fixup": {
    "fields_added": ["instructions"],
    "fields_overridden": ["store", "stream"]
  }
}
```

Field is **omitted entirely** when no fixup happened (agent sent a
correctly-formed body). Operators grepping audit don't see noise on
every codex call — only the fixup-triggering calls surface.

### Default instructions text — soft-API note

`"You are a helpful assistant."` is intentionally neutral. If you
need a specific style (terse, formal, role-play, etc.), set
`instructions` in the agent's request — locksmith preserves it.
Don't rely on the default text staying stable across versions; it
may change to a tighter or more explicit phrasing in future
locksmith releases.

### Why locksmith owns this (not the agents)

Same answer as G2's "why locksmith owns the header":

- Agents proxied through locksmith may not know they're talking to
  codex specifically. They see a generic OpenAI-compatible
  `/responses` endpoint and send a generic body shape.
- Pushing codex awareness back to every agent means every agent
  needs codex-specific code paths, defeating the proxy's value.
- Locksmith already knows (it has the registration metadata, it
  routes by upstream URL). Encoding the quirk in one place is
  cheaper than encoding it in N places.

### Wire framing — Content-Length / Transfer-Encoding stripped

Because G3 may rewrite the body to a different size than what the
agent sent, locksmith strips `Content-Length` and `Transfer-Encoding`
from forwarded headers and lets reqwest recompute them from the
actual outgoing body. This applies to **every** request, not just
codex — locksmith owns the wire framing on the upstream side.

If you're debugging a 400 from upstream and your agent's HTTP
client logs show a `Content-Length` mismatch, the cause is
elsewhere — locksmith's outgoing `Content-Length` always matches
the body it sends.

## Required-header injection (Phase G4)

Two more codex-specific headers — `OpenAI-Beta` and `originator` —
are required by chatgpt.com on every `/backend-api/codex/*`
request. Locksmith injects both transparently (Phase G4) on every
request to a route whose effective profile is
`openai-codex-responses` (see `--profile`).

| Header | Value | Behavior |
|---|---|---|
| `OpenAI-Beta` | `responses=experimental` | **Forced** — locksmith strips any agent-supplied value and injects this constant. The endpoint is beta-gated and rejects requests without it. |
| `originator` | `<agent-name>` | **Preserved if agent supplies one**, else injected from `AgentIdentity.name`. Codex uses originator for request attribution; preserving the agent's value lets agents that already track this (e.g., `originator: codex_cli_rs` from a wrapper) keep their existing identity. |

Together with G2 (`ChatGPT-Account-ID`) and G3 (body fields), G4
closes the codex integration loop. Agents now call codex through
locksmith with only:

```
Authorization: Bearer lk_<public_id>.<secret>
Content-Type: application/json

{"model":"gpt-5.5","input":[...]}
```

Locksmith owns every codex-specific wire piece — no codex-aware
client code required on the agent side.

## See also

- [`per-agent-credentials.md`](per-agent-credentials.md) — operator
  surface for `set-credential` / `unset-credential` and the
  `--oauth-session` flag.
- [`trust-boundary.md`](trust-boundary.md) — broader credential
  flow covering all auth shapes.
- [`agents/hermes.md`](../agents/hermes.md)
  and [`agents/openclaw.md`](../agents/openclaw.md) —
  agent-side configuration to consume OAuth-backed providers.
