# Linear

Locksmith holds a Linear API key and presents it for your agents. Agents
call Linear's GraphQL API with their own Locksmith bearer. They never see
the Linear key. A request policy holds each route to Linear's one endpoint,
`POST /graphql`.

This page is for the operator, and it is the entry page for Linear. The
agent side is the [`locksmith-linear` skill](../../skills/locksmith-linear/SKILL.md),
which Locksmith serves at `/skill/locksmith-linear` and inlines into each
agent's `/skill`.

## Credential modes

A Linear API key belongs to one person in one workspace. It reaches that
workspace only, and it acts as that person, with that person's permissions.
So Locksmith reaches Linear with one HTTP route per workspace, named
`linear-<workspace>`. For a second workspace, add a second route with a key
from that workspace. Each mode below says what it widens.

### One key on a broker route

One key sits on the route as its key, and every agent on the route uses it.
Linear wants the key bare in `Authorization`, with no `Bearer` prefix, so
the key is sealed as a header credential.

This mode widens the most. Every agent acts as the key's owner, and Linear
shows that person as the author of every comment and issue the agents make.
Create the key under a Linear user made for your agents, not under your own
account.

### A key per agent

When each agent should act as its own Linear user, give each one its own
key. The keys sit on a second route, `linear-agents-<workspace>`, one sealed
credential per agent. A broker route can't hold them, because it always
sends its one key.

This mode widens the least. Linear names each agent's user as the author,
and you can revoke one agent's key without touching the others.

### What a request policy can and can't separate

Every query and every mutation is a `POST` to `/graphql`. A request policy
matches methods and paths, so it can hold a route to `POST /graphql` and
nothing else. It can't let an agent read issues and refuse it changes. To
limit what an agent can change, limit the key: its permissions and teams in
Linear, as in [Permissions](#permissions).

### OAuth to Linear's hosted MCP server

Linear runs an MCP server. Locksmith reaches it as a native MCP route
through the `linear-hosted-v1` OAuth profile, with a public client and
Linear's `read` scope. The operator picks a finite list of tools, such as
`get_issue` and `get_project`, and grants each agent the tools it may call.
Agents call it through `/mcp/<name>`, not the GraphQL skill.
[Hosted Linear accounts for native MCP](../operator/hosted-linear.md) sets it
up. This mode is not yet tested against live Linear.

Choose it when agents only need to read. It gives each agent a reviewed list
of tools instead of all of GraphQL. Choose an API key route when agents
need to comment, create issues or change state.

## Set up a broker route

These steps create one route for one workspace, holding one key. Then they
grant the route to an agent, and check the workspace as that agent.

Before you start, you need:

- Locksmith running with the sealing key, as in
  [journey 3](../guide/03-credential-custody.md#start-the-daemon-with-the-key).
- `LOCKSMITH_PORT` set to the agent port, as in
  [journey 1](../guide/01-install.md).
- The operator CLI, `curl` and `jq`.
- A Linear API key, created in the workspace under **Settings**, **Security
  & access**, with the permissions in [Permissions](#permissions). Save it
  in `$LOCKSMITH_HOME/linear-key`. Only you may read the file.
- The workspace's URL key: the part after `linear.app/` in its URLs.

Keep the key out of shell history and process listings. Paste it into an
editor, or pipe it from your secret manager.

### Step 1/6: Name the workspace and its route

Route names take only lower-case letters, digits and `-`:

<!-- uat:step names -->
```sh
export LINEAR_WORKSPACE="example-workspace"
export LINEAR_ROUTE="linear-$LINEAR_WORKSPACE"
```

### Step 2/6: Create the route

<!-- uat:step route -->
```sh
locksmith tool put "$LINEAR_ROUTE" \
  --upstream "${LINEAR_API_URL:-https://api.linear.app}" \
  --auth none --broker --no-identity-header --egress direct \
  --metadata service=linear \
  --description "Linear GraphQL API for the $LINEAR_WORKSPACE workspace." \
  > /dev/null
```

It is a broker route: every agent on it uses the route's one key.
`--no-identity-header` keeps the caller's id out of requests to Linear.

### Step 3/6: Seal the key as the route's key

<!-- uat:step key -->
```sh
locksmith tool set-key "$LINEAR_ROUTE" --header Authorization < "$LOCKSMITH_HOME/linear-key"
```

`--header Authorization` sends the key bare. Without it, Locksmith sends
`Bearer <key>`, which Linear refuses. The command prints a reference, never
the value.

### Step 4/6: Hold the route to GraphQL

<!-- uat:step policy -->
```sh
locksmith tool request-policy "$LINEAR_ROUTE" --allow 'POST /graphql' > /dev/null
```

### Step 5/6: Grant an agent the route

<!-- uat:step agent -->
```sh
umask 077
locksmith --format json agent register --name triage-bot \
  --allowlist "$LINEAR_ROUTE" > "$LOCKSMITH_HOME/triage-bot.json"
export TRIAGE_BOT_ID="$(jq -r .public_id "$LOCKSMITH_HOME/triage-bot.json")"
export TRIAGE_BOT_TOKEN="$(jq -r .token "$LOCKSMITH_HOME/triage-bot.json")"
locksmith agent set-credential "$TRIAGE_BOT_ID" "$LINEAR_ROUTE" --broker > /dev/null
```

Hand the agent its token, then delete `triage-bot.json`. For an agent you
already have, add the route with
[`agent modify --allowlist`](../reference/cli-reference.md#agent--agent-management-operator).
That flag replaces the whole list, so name every route the agent keeps. Then
run the last command.

### Step 6/6: Check the workspace as the agent

Locksmith doesn't check a Linear key's workspace when it seals it. Ask
Linear which workspace the key reaches, as the agent:

<!-- uat:step check -->
```sh
url_key="$(curl -fsS -X POST \
  -H "Authorization: Bearer $TRIAGE_BOT_TOKEN" -H 'Content-Type: application/json' \
  --data '{"query":"{ viewer { name organization { urlKey } } }"}' \
  "http://127.0.0.1:$LOCKSMITH_PORT/api/$LINEAR_ROUTE/graphql" \
  | jq -r '.data.viewer.organization.urlKey')"
echo "$LINEAR_ROUTE reaches $url_key"
[ "$url_key" = "$LINEAR_WORKSPACE" ]
```

The step fails unless the URL key matches. On a mismatch, the key belongs
to another workspace: seal one from the right workspace, as in
[Replace the key](#replace-the-key).

## Give an agent its own key

These steps add the per-agent route and one agent with its own key. Create
the key while signed in to Linear as that agent's user, and save it in
`$LOCKSMITH_HOME/planner-bot-linear-key` first.

<!-- uat:step agents-route -->
```sh
export LINEAR_AGENTS_ROUTE="linear-agents-$LINEAR_WORKSPACE"
locksmith tool put "$LINEAR_AGENTS_ROUTE" \
  --upstream "${LINEAR_API_URL:-https://api.linear.app}" \
  --auth none --egress direct --metadata service=linear \
  --description "Linear GraphQL API for $LINEAR_WORKSPACE, one key per agent." \
  > /dev/null
locksmith tool request-policy "$LINEAR_AGENTS_ROUTE" --allow 'POST /graphql' > /dev/null
```

The route has no `--broker` and no key. Register the agent, and seal its key
on its own account binding:

<!-- uat:step own-agent -->
```sh
umask 077
locksmith --format json agent register --name planner-bot \
  --allowlist "$LINEAR_AGENTS_ROUTE" > "$LOCKSMITH_HOME/planner-bot.json"
export PLANNER_BOT_ID="$(jq -r .public_id "$LOCKSMITH_HOME/planner-bot.json")"
export PLANNER_BOT_TOKEN="$(jq -r .token "$LOCKSMITH_HOME/planner-bot.json")"
locksmith agent set-credential "$PLANNER_BOT_ID" "$LINEAR_AGENTS_ROUTE" \
  --stored-header-stdin --header Authorization \
  < "$LOCKSMITH_HOME/planner-bot-linear-key" > /dev/null
```

Repeat the block for each agent, with its own name and key file. Check each
agent's workspace as in Step 6, with its token and route.

## Replace the key

Write the new key to `$LOCKSMITH_HOME/linear-key`, then seal it:

<!-- uat:step rotate -->
```sh
locksmith tool set-key "$LINEAR_ROUTE" --header Authorization < "$LOCKSMITH_HOME/linear-key"
```

Agents need no change. Rerun Step 6 to check the new key's workspace. Then
revoke the old key in Linear. For an agent with its own key, rerun its
`set-credential` command.

## Permissions

Linear lets you limit a new key to some permissions and to some teams. A
key can never do more than its owner can. Pick the narrowest permissions
that cover what your agents do:

| Agent operation | GraphQL | Key permission |
|---|---|---|
| Read issues, projects and comments | `viewer`, `issue`, `issues`, `projects` queries | Read |
| Comment on an issue | `commentCreate` mutation | Create comments, or Write |
| Create an issue | `issueCreate` mutation | Create issues, or Write |
| Change an issue's state, assignee or labels | `issueUpdate` mutation | Write |
| Change workspace settings, teams or members | admin mutations | Admin; never give it to an agent |

Limit the key's teams to those the agents work in. The key's owner must be
a member of each.

## Gotchas

- **Linear errors often arrive as HTTP `200`.** The body carries an `errors`
  array, and `data` may be `null`. A malformed query gets `400`. Locksmith
  passes both through.
- **Send the key bare.** A key sent as `Bearer <key>` gets `401` from Linear.
  Seal it with `--header Authorization`.
- **One key reaches one workspace.** A key from another workspace is sealed
  without complaint, and the agent reads the wrong workspace. Step 6 catches
  it.
- **A route key is shared.** Linear rate-limits by the key's owner, so every
  agent on a broker route counts against one limit.
- **Queries and mutations look alike to Locksmith.** Both are
  `POST /graphql`, so Locksmith's audit rows can't tell a read from a
  change. Each issue's history in Linear shows who changed it.

## Checklist

- [ ] One route per workspace, upstream `https://api.linear.app`.
- [ ] Each key sits in a file only you can read, or in your secret manager.
- [ ] Every key is sealed with `--header Authorization`.
- [ ] Every Linear route allows only `POST /graphql`.
- [ ] Every Linear route sets `--metadata service=linear`.
- [ ] Each agent has a grant and a selection on every route it uses.
- [ ] Step 6 shows the workspace you expect for each route.
- [ ] An agent's `/tools` lists each route with `/skill/locksmith-linear`.

## Links

- [All services](README.md)
- [The `locksmith-linear` skill](../../skills/locksmith-linear/SKILL.md)
- [Hosted Linear accounts for native MCP](../operator/hosted-linear.md)
- [Route request policy](../guide/11-route-request-policy.md)
- [Sealed credentials and the sealing key](../guide/03-credential-custody.md)
- [Glossary](../reference/glossary.md)
