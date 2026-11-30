---
name: locksmith-codex
description: Call the OpenAI Codex Responses API (ChatGPT plan auth) through a Locksmith route. Locksmith injects the OAuth token, the account and beta headers and the body fields codex requires, so the agent sends only its Locksmith bearer and a minimal Responses body. Use when Locksmith's /models or /tools lists a route with service codex.
license: MIT
metadata:
  version: "3.0.0"
---

# Codex through Locksmith

A codex route is an HTTP connection whose upstream is the ChatGPT Codex
backend (`.../backend-api/codex`) or which the operator gave the
`openai-codex-responses` profile. Locksmith's `/models` (or `/tools`) lists it
with `"service": "codex"`. The seeded route is the model `codex`; use the name
your listing shows wherever this guide says `<route>`.

## What Locksmith does for you

- `Authorization`: the OAuth access token, refreshed ahead of expiry. You
  never see it.
- `ChatGPT-Account-ID`: the account from the access token, on every
  `/backend-api/codex/*` call.
- `OpenAI-Beta`: forced to `responses=experimental`; a value you send is
  replaced.
- `originator`: your agent name, unless you send your own.
- Body of `/responses` calls: `store` forced to `false`, `stream` forced to
  `true`, `instructions` set to a default when you leave it out (yours is
  kept), and `max_output_tokens` removed (the backend refuses it).

## Your minimal call

```
POST /api/<route>/responses
Authorization: Bearer $LOCKSMITH_TOKEN
Content-Type: application/json

{"model":"gpt-5.5","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]}]}
```

The response is always a server-sent event stream, whatever you send for
`stream`, so your client must read SSE.

## Limits and errors

- Bodies up to the route's body limit are rewritten; a larger one returns
  413 `codex_body_too_large` and is not sent.
- 503 `oauth_session_missing` or `oauth_refresh_failed` means the operator's
  codex login is absent or expired. Don't retry in a loop; ask your operator
  to re-run the codex OAuth bootstrap for your account.

The generic Locksmith skill (`/skill/locksmith`) covers authentication,
discovery and the error envelope.
