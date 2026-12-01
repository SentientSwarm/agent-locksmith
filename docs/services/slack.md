# Slack

Locksmith holds a Slack token and presents it for your agents. Agents call
Slack's Web API and download Slack files with their own Locksmith bearer.
They never see the Slack token. A method policy on each agent's account
binding decides which Slack methods it may call.

This page is for the operator, and it is the entry page for Slack. The agent
side is the [`locksmith-slack` skill](../../skills/locksmith-slack/SKILL.md),
which Locksmith serves at `/skill/locksmith-slack` and inlines into each
agent's `/skill`. The pages under [Links](#links) cover OAuth, diagnostics and
the design in depth.

## Credential modes

Slack issues tokens per workspace, and each token acts as one identity. Pick
the token by who the agent should post as. Each mode below says what it
widens.

### One token on a broker route

One Slack token sits on a route named `slack-<workspace>` as the route's key.
Every agent on the route uses it. The route declares the workspace's team id
with `--slack-team-id`. Before Locksmith seals a token, it calls Slack's
`auth.test` with it. A token from another workspace is refused with
`400 slack_workspace_mismatch`, and nothing is stored. A revoked or invalid
token, or an unreachable Slack, gives `502 slack_workspace_check_failed`.

The token decides who the agents are on Slack:

- A **user token** (`xoxp-`) acts as the person who installed the app. Posts
  show that person's name. It reaches every channel and direct message that
  person can read. Use it for agents that act for you.
- A **bot token** (`xoxb-`) acts as the Slack app. Posts show the app's name.
  It reads history only in channels the app was invited to. Use it for shared or
  team-facing agents.

A user token widens the most: agents read and post as you everywhere. Fence
every agent on it with a method policy.

### A token per agent

When each app agent has its own Slack app, give each one its own bot token.
The tokens sit on a second route, `slack-apps-<workspace>`, one sealed
credential per agent. A broker route can't hold them, because it always sends
its one key. The workspace check runs for each agent's token too.

This mode widens the least. Each agent posts under its own name, and you can
revoke one agent without touching the others.

### Method policy

A method policy belongs to one agent's account binding. It lists the Slack
methods the agent may call, such as `chat.postMessage` or `conversations.*`.
Deny rules win. Locksmith refuses any other method with
`403 method_not_allowed` before it reaches Slack. A binding without a policy
may call every method the token allows.

The policy limits methods, not channels or message text. Slack's scopes and
channel membership still bound what the token can reach.
[ADR-0001](../adr/0001-binding-method-policy.md) explains the design.

### Files route

A message's files carry a `url_private` link on `https://files.slack.com`.
Fetching it needs the Slack token, so it needs its own route,
`slack-files-<workspace>`. A request policy holds that route to
`GET /files-pri/**`, which is file downloads only. The method policy applies
to Web API methods, not file paths, so the files route uses a request policy.

### OAuth to Slack's hosted MCP server

Slack runs an MCP server at `https://mcp.slack.com/mcp`. Locksmith reaches it
as a native MCP route with confidential OAuth. Locksmith checks the
workspace and the user at consent. The `slack-confidential-v1` profile asks
for two scopes, `search:read.public` and `channels:history`, so agents can
search and read but can't post.
[Confidential Slack OAuth accounts](../operator/slack-oauth.md) sets it up.
Agents call it through `/mcp/<name>`, not the Web API skill. This mode is
not yet tested against live Slack.

### Socket Mode

Socket Mode is not supported.

## Set up a broker route

These steps create a Web API route and a files route for one workspace, each
holding one token. Then they grant both to an agent with a method policy.

Before you start, you need:

- Locksmith running with the sealing key, as in
  [journey 3](../guide/03-credential-custody.md#start-the-daemon-with-the-key).
- `LOCKSMITH_PORT` set to the agent port, as in
  [journey 1](../guide/01-install.md).
- The operator CLI, `curl` and `jq`.
- A Slack app installed in the workspace, with the scopes in
  [Permissions](#permissions).
- Its user or bot token, saved in `$LOCKSMITH_HOME/slack-token`. Only you
  may read the file.
- The workspace's team id, which starts with `T`. `auth.test` returns it as
  `team_id`.

Keep the token out of shell history and process listings. Paste it into an
editor, or pipe it from your secret manager.

### Step 1/7: Name the workspace and its routes

Route names take only lower-case letters, digits and `-`:

<!-- uat:step names -->
```sh
export SLACK_WORKSPACE="example-workspace" SLACK_TEAM_ID="T0123456789"
export SLACK_ROUTE="slack-$SLACK_WORKSPACE" SLACK_FILES_ROUTE="slack-files-$SLACK_WORKSPACE"
```

### Step 2/7: Create the Web API route

<!-- uat:step api-route -->
```sh
locksmith tool put "$SLACK_ROUTE" \
  --upstream "${SLACK_API_URL:-https://slack.com/api}" \
  --auth none --broker --no-identity-header --egress direct \
  --slack-team-id "$SLACK_TEAM_ID" --metadata service=slack \
  --description "Slack Web API for $SLACK_WORKSPACE." \
  > /dev/null
```

`--no-identity-header` keeps the caller's id out of requests to Slack. The
team id can't change later. For another workspace, create another route.

### Step 3/7: Seal the token as the Web API route's key

<!-- uat:step api-key -->
```sh
locksmith tool set-key "$SLACK_ROUTE" < "$LOCKSMITH_HOME/slack-token"
```

Locksmith calls `auth.test` with the token first, and seals it only when the
team id matches. It sends the token as `Authorization: Bearer <token>`. The
command prints a reference, never the value.

### Step 4/7: Create the files route

<!-- uat:step files-route -->
```sh
locksmith tool put "$SLACK_FILES_ROUTE" \
  --upstream "${SLACK_FILES_URL:-https://files.slack.com}" \
  --auth none --broker --no-identity-header --egress direct \
  --metadata service=slack \
  --description "Slack file downloads for $SLACK_WORKSPACE." \
  > /dev/null
```

The files host has no `auth.test`, so this route declares no team id.

### Step 5/7: Seal the same token on the files route

Run this step only after Step 3 succeeded. The files route has no workspace
check, so Step 3 is the token's only check.

<!-- uat:step files-key -->
```sh
locksmith tool set-key "$SLACK_FILES_ROUTE" < "$LOCKSMITH_HOME/slack-token"
```

### Step 6/7: Hold the files route to downloads

<!-- uat:step files-policy -->
```sh
locksmith tool request-policy "$SLACK_FILES_ROUTE" --allow 'GET /files-pri/**' > /dev/null
```

### Step 7/7: Grant an agent both routes with a method policy

<!-- uat:step agent -->
```sh
umask 077
locksmith --format json agent register --name chat-bot \
  --allowlist "$SLACK_ROUTE,$SLACK_FILES_ROUTE" > "$LOCKSMITH_HOME/chat-bot.json"
export CHAT_BOT_ID="$(jq -r .public_id "$LOCKSMITH_HOME/chat-bot.json")"
export CHAT_BOT_TOKEN="$(jq -r .token "$LOCKSMITH_HOME/chat-bot.json")"
locksmith agent set-credential "$CHAT_BOT_ID" "$SLACK_ROUTE" --broker > /dev/null
locksmith agent set-credential "$CHAT_BOT_ID" "$SLACK_FILES_ROUTE" --broker > /dev/null
locksmith agent method-policy "$CHAT_BOT_ID" "$SLACK_ROUTE" \
  --allow 'auth.test,conversations.*,chat.*,reactions.*,files.*,users.*,search.*,pins.*' \
  --deny 'admin.*,apps.*,team.*,users.profile.set,chat.delete' > /dev/null
```

Hand the agent its token, then delete `chat-bot.json`. Narrow the allow list
to what the agent needs.

For an agent you already have, grant the routes last. If its allow list
already names either route, remove it first. Run the last three commands, with
its public ID in `CHAT_BOT_ID`. Check that all three succeeded, and keep the
routes off its allow list until they have. Then add both routes with
[`agent modify --allowlist`](../reference/cli-reference.md#agent--agent-management-operator).
That flag replaces the whole list, so name every route the agent keeps. The
other order leaves Slack unrestricted for that agent until the method policy
is set, and stays that way if the policy command fails.

## Give an app agent its own token

These steps add the per-agent route and one app agent. Save the agent's bot
token in `$LOCKSMITH_HOME/release-bot-token` first.

<!-- uat:step app-route -->
```sh
export SLACK_APPS_ROUTE="slack-apps-$SLACK_WORKSPACE"
locksmith tool put "$SLACK_APPS_ROUTE" \
  --upstream "${SLACK_API_URL:-https://slack.com/api}" \
  --auth none --egress direct \
  --slack-team-id "$SLACK_TEAM_ID" --metadata service=slack \
  --description "Slack Web API for $SLACK_WORKSPACE, one bot token per agent." \
  > /dev/null
```

The route has no `--broker` and no key. Register the agent, and seal its
token on its own account binding:

<!-- uat:step app-agent -->
```sh
umask 077
locksmith --format json agent register --name release-bot \
  --allowlist "$SLACK_APPS_ROUTE" > "$LOCKSMITH_HOME/release-bot.json"
export RELEASE_BOT_ID="$(jq -r .public_id "$LOCKSMITH_HOME/release-bot.json")"
export RELEASE_BOT_TOKEN="$(jq -r .token "$LOCKSMITH_HOME/release-bot.json")"
locksmith agent set-credential "$RELEASE_BOT_ID" "$SLACK_APPS_ROUTE" \
  --stored-bearer-stdin < "$LOCKSMITH_HOME/release-bot-token" > /dev/null
locksmith agent method-policy "$RELEASE_BOT_ID" "$SLACK_APPS_ROUTE" \
  --allow 'auth.test,conversations.*,chat.postMessage,reactions.*' > /dev/null
```

Locksmith checks this token with `auth.test` too. Repeat the block for each
app agent, with its own name and token file.

## Verify an agent call

Run these as the agent, with its token. First, list the agent's Slack routes:

<!-- uat:step discover -->
```sh
curl -fsS -H "Authorization: Bearer $CHAT_BOT_TOKEN" \
  "http://127.0.0.1:$LOCKSMITH_PORT/tools" \
  | jq -r '.tools[] | select(.service == "slack") | [.name, .skill] | @tsv'
```

Both routes list `/skill/locksmith-slack`. Call `auth.test`, which the method
policy allows:

<!-- uat:step whoami -->
```sh
curl -fsS -X POST -H "Authorization: Bearer $CHAT_BOT_TOKEN" \
  "http://127.0.0.1:$LOCKSMITH_PORT/api/$SLACK_ROUTE/auth.test" \
  | jq -r '"\(.ok) \(.team_id) \(.user)"'
```

The answer starts with `true` and the team id. Last, see the method policy
refuse an admin method before anything reaches Slack:

<!-- uat:step refused -->
```sh
curl -sS -w '\nHTTP %{http_code}\n' -X POST \
  -H "Authorization: Bearer $CHAT_BOT_TOKEN" \
  "http://127.0.0.1:$LOCKSMITH_PORT/api/$SLACK_ROUTE/admin.users.list"
```

The answer is `403` with `method_not_allowed`.

## Replace the token

Write the new token to `$LOCKSMITH_HOME/slack-token`, then seal it on both
routes:

<!-- uat:step rotate -->
```sh
locksmith tool set-key "$SLACK_ROUTE" < "$LOCKSMITH_HOME/slack-token" \
  && locksmith tool set-key "$SLACK_FILES_ROUTE" < "$LOCKSMITH_HOME/slack-token"
```

Agents need no change. The files route has no check of its own, so the `&&`
seals it only after the Web API route's check passes. If the new token
belongs to another workspace, the first command fails with
`400 slack_workspace_mismatch`. Both old keys stay sealed and keep working. For an app agent, rerun its `set-credential` line.

## Permissions

What each agent operation needs. Slack names the scopes; the method-policy
entry is the one Step 7 allows.

| Agent operation | Slack method or request | Scopes | Method-policy entry |
|---|---|---|---|
| Read channel history | `conversations.history`, `conversations.replies` | `channels:history`, `groups:history`, `im:history`, `mpim:history` | `conversations.*` |
| List channels | `conversations.list` | `channels:read`, `groups:read` | `conversations.*` |
| Search messages | `search.messages` | `search:read`, user tokens only | `search.*` |
| Post a message | `chat.postMessage` | `chat:write` | `chat.*` |
| React to a message | `reactions.add` | `reactions:write` | `reactions.*` |
| Upload a file | `files.getUploadURLExternal`, a `POST` of the bytes to the returned `upload_url`, then `files.completeUploadExternal` | `files:write` | `files.*`; the `POST` goes to `files.slack.com` directly, not through a route |
| Download a file | `GET` the file's `url_private` through the files route | `files:read` | none; the files route allows `GET /files-pri/**` |
| Check the token's identity | `auth.test` | none | `auth.test` |
| Change workspace settings or apps | `admin.*`, `team.*`, `apps.*` | admin scopes | refused by the deny list |

A method the policy refuses returns `403 method_not_allowed` and writes a
`method_policy_denied` audit row. Nothing reaches Slack.

## Gotchas

- **Slack errors arrive as HTTP `200`.** The body carries `"ok": false` and
  an `error`, such as `missing_scope`. Locksmith passes it through.
- **Locksmith's refusals are HTTP `403`.** Their body carries
  `error.code`. Slack's errors carry `error` as a string instead.
- **Bot tokens can't search.** `search.messages` needs a user token.
- **Bots see only channels they joined.** Invite the app to a channel, or
  Slack answers `not_in_channel`.
- **Agents share one rate limit.** Slack limits each method per app and
  workspace, and answers `429` with `Retry-After`. Every agent on a broker route
  counts against one limit.
- **The team id is fixed.** Locksmith refuses to add, change or remove
  `--slack-team-id` on an existing route. Create a new route instead.
- **Method names are literal.** With a method policy, Locksmith refuses
  `%`-escapes, extra slashes and trailing segments after the method name.
- **Slack routes can't switch backends.** A route with a team id refuses
  every switch with `409 slack_workspace_backend_unsupported`. Create a new
  route instead.
- **File names must be plain.** The files route's request policy refuses a
  path with a `%`-escape, so a file name Slack escapes can't download.

## Checklist

- [ ] One Web API route per workspace, with `--slack-team-id`.
- [ ] Each token sits in a file only you can read, or in your secret manager.
- [ ] The files route allows only `GET /files-pri/**`.
- [ ] Every agent binding on a user-token route carries a method policy.
- [ ] Every Slack route sets `--metadata service=slack`.
- [ ] Each agent has a grant and a selection on every route it uses.
- [ ] An agent's `/tools` lists each route with `/skill/locksmith-slack`.

## Links

- [All services](README.md)
- [The `locksmith-slack` skill](../../skills/locksmith-slack/SKILL.md)
- [Confidential Slack OAuth accounts](../operator/slack-oauth.md)
- [Slack OAuth lifecycle and upgrades](../operator/slack-oauth-lifecycle.md)
- [Slack callback setup and upgrade](../operator/slack-callback.md)
- [Slack identity response and safe diagnostics](../operator/slack-identity-diagnostics.md)
- [Slack token metadata diagnostics](../operator/slack-token-diagnostics.md)
- [Slack through Locksmith: architecture](../concepts/slack-architecture.md)
- [Slack workspace credential ingestion](../concepts/slack-workspace-architecture.md)
- [Method policy reference](../reference/cli-reference.md#upstream-method-policy)
- [Sealed credentials and the sealing key](../guide/03-credential-custody.md)
- [Glossary](../reference/glossary.md)
