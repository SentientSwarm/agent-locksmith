# ADR-oauth-credentials: Hold OAuth sessions sealed in Locksmith, and refresh them there

Status: Accepted  
Date: 2026-12-02

## Context

Most upstreams accept a static API key, which Locksmith injects as it is. Some accept only
OAuth access tokens, such as the ChatGPT-plan Codex backend. An access token is short-lived
and backed by a long-lived refresh token. That changes four things for a credential proxy:

- The first token comes from an interactive sign-in, not a value the operator pastes once.
- Access tokens expire, so something must refresh them, and a refresh can fail.
- The refresh token must survive a restart, and keeping it in cleartext is unacceptable.
- One route sees many access tokens over time, so audit needs a stable session identity.

An agent calling through Locksmith holds only its own Locksmith credential. It can't decode
or refresh the provider's token. Anything the upstream derives from that token has to come
from Locksmith.

The decision was first recorded in an earlier stack-level design record dated 2026-05-06.
Additions for the Codex backend were dated 2026-05-07 and 2026-05-08. This ADR restates it
from the code as built, including session labels and the account id. Line citations refer
to commit `ee0beeb`.

## Decision

**Two OAuth credential kinds.** A route's `auth` can be `oauth_pkce` or `oauth_device_code`
(`src/registrations/auth_spec.rs:105`, `:130`). Each names the provider's client and token
endpoint, with the fields its sign-in flow needs.

**Bootstrap puts a refresh token into Locksmith.** `locksmith oauth bootstrap` sends a
refresh token, from the provider's own sign-in, to the admin API
(`src/cli/commands/oauth.rs:142-157`). Locksmith seals it and exchanges it at once for the
first access token. For the ChatGPT-plan Codex dialect only, `locksmith oauth device-login`
has the daemon run the device-code sign-in itself (`src/oauth/admin/device_login.rs:227-239`).
Then no token passes through the operator's shell. Locksmith runs no PKCE browser flow for
these routes. Native MCP's controlled OAuth is a separate design, described in
[native OAuth](../operator/native-oauth.md).

**Sessions are sealed at rest.** Sessions live in `oauth_sessions`, one row per route and
session label (`migrations/0022_declared_oauth_contract.sql:10-39`). Both tokens are sealed
with AES-256-GCM, each under a fresh random 12-byte nonce (`src/oauth/sealing.rs:144-153`).
The key is 32 bytes, base64-encoded, from `LOCKSMITH_OAUTH_SEALING_KEY`
(`src/oauth/sealing.rs:22-24`). Without the key the daemon mounts no OAuth admin routes
(`src/daemon.rs:1197`). A request to an OAuth route then fails with
`503 oauth_sealing_key_unset` (`src/proxy/oauth.rs:33-38`).

**Each account binding names a session label.** One route can hold sessions for several
accounts, one per label. An agent's account binding on an OAuth route must name a non-empty
label (`src/proxy/selection.rs:123-127`).

**Locksmith refreshes ahead of expiry, under one lock per session.** A background task wakes
every 30 seconds (`src/oauth/refresh.rs:76`). It refreshes a session that expires within 5
minutes, isn't degraded or pending, and whose route is active. One or more account bindings
must select it, all with identical metadata, and the token call needs a usable egress
(`src/oauth/refresh/background.rs:86`, `:103-118`, `:155-187`). A request whose access token
is missing, or within 60 seconds of expiry, refreshes it inline (`src/proxy/oauth.rs:144-150`). Both
paths hold the same per-session lock, so they can't race
(`src/oauth/refresh/background.rs:121`, `src/proxy/oauth.rs:60`).

**A failed refresh stops the session, loudly.** A request whose inline refresh fails gets
`503 oauth_refresh_failed` (`src/proxy/oauth.rs:201-211`). The session is then marked in one
of two ways, each with a warning in the operational log
(`src/oauth/refresh/failure.rs:13-31`, `:36-46`):

- **Pending.** A refresh commits a pending marker before it calls the token endpoint
  (`src/oauth/refresh/exchange.rs:34-37`). A failure after that point may have rotated the
  token at the provider, so the session stays pending. Requests on it get
  `503 oauth_reconnect_required` (`src/proxy/oauth.rs:114-120`).
- **Degraded.** A failure before the marker is committed marks the session degraded. Examples
  are unusable OAuth metadata and an empty refresh token. Requests on it get
  `503 oauth_refresh_failed` (`src/proxy/oauth.rs:122-128`).

Neither state is refreshed again. If neither mark can be written, for example because the
database refused the write or the row changed meanwhile, the session stays as it was. Only
the daemon log records that failure (`src/oauth/refresh/failure.rs:32-35`), and a later
refresh tries again. The operator revokes the session locally and bootstraps it
with freshly issued credentials, as [OAuth recovery](../operator/oauth-recovery.md)
describes. For the Codex dialect, `locksmith oauth device-login` can replace it instead. A
route with no session fails with `503 oauth_session_missing`. Each refusal leaves an
`oauth_unavailable` audit row, with the cause in `details.oauth_cause`
(`src/proxy.rs:2614-2617`). Nothing is sent upstream.

**Audit names the session, never the token.** Proxied rows carry `auth_mode` `oauth_pkce` or
`oauth_device_code`, and an `oauth_session_id`. That id is 16 hex characters of a SHA-256
over the route name, the label and the session's creation time
(`src/oauth/session/record.rs:74-87`). It stays the same across refreshes and changes with
each bootstrap.

**Locksmith owns the Codex backend's wire requirements.** They apply to a route whose profile
is `openai-codex-responses`. A profile stored on the route wins. A route without one gets
this profile when its upstream path contains `/backend-api/codex`
(`src/registrations/profile.rs:34-45`).

- At each bootstrap and refresh, Locksmith reads `chatgpt_account_id` from the JWT payload of
  the access token the provider returned, without checking the signature. It stores the value
  as the session's `account_id` (`src/oauth/jwt.rs:62`, `src/oauth/session/write.rs:20`).
- It sends that value as `ChatGPT-Account-ID` (`src/proxy.rs:1034-1038`). As built, it doesn't
  strip a `ChatGPT-Account-ID` header the agent sent (`src/proxy.rs:888-907`), so the upstream
  receives the agent's value as well.
- On a path ending in `/responses`, a JSON object body gets `store: false` and `stream: true`.
  It gets default `instructions` when it has none, and loses `max_output_tokens`
  (`src/codex_body.rs:86-97`, `src/proxy.rs:685-686`).
- Only top-level fields change, and other bodies pass unchanged. A body over the route's
  `body_limit_bytes` gets `413 codex_body_too_large`. Changes go in the audit row's
  `details.codex_body_fixup`.
- Every request gets `OpenAI-Beta: responses=experimental`, replacing any value the agent sent.
  An agent's own `originator` header is kept; otherwise Locksmith sends the agent's name
  (`src/proxy.rs:1057-1062`).

## Consequences

- Agents call OAuth upstreams with only their Locksmith credential. They never see an access
  or refresh token, and they need nothing Codex-specific.
- Refresh tokens survive restarts, sealed. Losing `LOCKSMITH_OAUTH_SEALING_KEY` loses every
  session, and each must be bootstrapped again.
- A pending or degraded session refuses its agents until an operator acts. That is
  deliberate, because a silent retry would hide a revoked token. The cost is that someone must
  watch the operational log or the audit for these failures.
- The background window is a fixed 5 minutes. The first record planned
  `min(5 minutes, lifetime / 4)` with a 60-second floor. That helper exists
  (`src/oauth/refresh.rs:81`), but only tests call it. A token that lives under 5 minutes is
  therefore refreshed on every tick.
- A session no account binding selects is never refreshed in the background.
- Locksmith rewrites one Codex path's request body. It sets `OpenAI-Beta` on every Codex
  call, and `originator` when the agent sent none.
  When the backend changes its requirements, Locksmith needs a release. The default
  `instructions` text becomes something agents may come to rely on.
- The agent's name reaches the provider as `originator`, so it can appear in the provider's
  dashboards.
- The account header isn't yet fully Locksmith's. Because an agent's own
  `ChatGPT-Account-ID` is forwarded, an agent can still name an account. Closing that gap
  means stripping the header in code, as is done for `OpenAI-Beta`.
- Device login covers only OpenAI's dialect. Every other provider's refresh token is obtained
  outside Locksmith and passed to `locksmith oauth bootstrap`.

## Alternatives considered

- **One OAuth kind with a flow field.** Rejected: fields that one flow needs would be optional
  for the other. The type system couldn't enforce which.
- **A sealing key derived from the operator credential.** Rejected: the operator credentials
  file holds hashes only, so the daemon has no secret to derive from.
- **A sealed credentials file, or a plaintext file only its owner can read.** Rejected: the
  first tied OAuth to separate sealed-file work. Plaintext at rest was unacceptable.
- **Refreshing only on demand.** Rejected: the first request after each expiry would wait for
  a refresh, which hurts streaming responses. Inline refresh remains as the fallback.
- **Retrying a failed refresh with backoff.** Rejected: it would hide a revoked token from the
  operator and spend the provider's rate limit.
- **Passing the provider's 401 to the agent.** Rejected: the agent can't fix it. Locksmith
  holds the credential, so Locksmith reports the failure.
- **Letting agents decode the token, or send their own `ChatGPT-Account-ID`.** Rejected: the
  first exposes the token to the agent. The second lets an agent name an account that
  Locksmith can't check. The code doesn't enforce the second yet; see Consequences.
- **Checking the JWT's signature.** Rejected: Locksmith has no provider signing key. It
  reads only a token it has just received from the provider's token endpoint.
- **Rejecting a Codex request without `instructions`.** Rejected: it would break every generic
  agent, the case the fixup exists for.
- **Configurable default `instructions` or `OpenAI-Beta` values.** Rejected: `OpenAI-Beta`
  has one working value today. A setting for the default `instructions` text would add
  configuration for a one-line behaviour, so the text is a constant.
