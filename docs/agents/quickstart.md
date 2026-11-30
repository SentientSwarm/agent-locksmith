# Agent developer quickstart

Your agent calls services such as GitHub, Slack and Linear through
Locksmith. Locksmith holds the service credentials and adds them to each
call, so your agent never sees them. Your agent needs only two values from
the operator: the Locksmith URL and its own Locksmith token. If Locksmith
uses a private CA, your agent also needs its CA bundle.

This page takes you from those two values to a first call. Then it shows
how to install the Locksmith skills into an agent's skills directory.

## What you need

- The Locksmith URL, such as `https://locksmith.example.com:9200`.
- Your agent's Locksmith token. It starts with `lk_`.
- The CA bundle that signed Locksmith's certificate, if the URL starts with
  `https` and uses a private CA.
- `curl` and `jq`.

If your operator set Locksmith up for client certificates, your agent can
use its certificate instead of a token. See
[switch the agent to its certificate](../guide/04-enrol-agents.md#switch-the-agent-to-its-certificate).

The examples call GitHub on the route `github-checks-example-org`. That is
the route the [operator quickstart](../guide/00-quickstart.md) creates. Use
the routes and paths that your own `/tools` listing shows.

## Set up the agent's environment

The agent's token goes in a private directory, in a file only you can read.
Use an editor or your secret manager, so the token stays out of shell
history:

```sh
mkdir -p "$HOME/locksmith-agent" && chmod 700 "$HOME/locksmith-agent"
umask 077
"${EDITOR:-vi}" "$HOME/locksmith-agent/token"
```

If Locksmith uses a private CA, tell `curl` to trust it. Use the path of
your CA bundle:

```sh
export CURL_CA_BUNDLE="$HOME/locksmith-agent/ca.pem"
```

Set the URL and load the token. Replace the example URL with the one your
operator gave you:

<!-- uat:step env -->
```sh
export AGENT_DIR="$HOME/locksmith-agent"
export LOCKSMITH_URL="${LOCKSMITH_URL:-https://locksmith.example.com:9200}"
export LOCKSMITH_TOKEN="$(cat "$AGENT_DIR/token")"
curl -sS "$LOCKSMITH_URL/readyz"; echo
```

`/readyz` needs no token. Any JSON reply means the agent can reach
Locksmith. `"status":"ready"` means Locksmith is ready for calls.

## Fetch your skill and your routes

Fetch the personalized skill. It names your agent and lists your routes. It
also includes a guide for each service your agent can reach:

<!-- uat:step skill -->
```sh
curl -fsS -H "Authorization: Bearer $LOCKSMITH_TOKEN" "$LOCKSMITH_URL/skill" \
  > "$AGENT_DIR/skill.md"
grep -E '^## (Personalized for|Service guide)' "$AGENT_DIR/skill.md"
```

Give `skill.md` to your agent as its instructions. Fetch it again after the
operator changes your grants.

`/tools` lists the same routes as JSON. Each route that fronts a known
service names the service and its skill:

<!-- uat:step tools -->
```sh
curl -fsS -H "Authorization: Bearer $LOCKSMITH_TOKEN" "$LOCKSMITH_URL/tools" \
  > "$AGENT_DIR/tools.json"
jq -r '.tools[] | [.name, .service // "-", .skill // "-"] | @tsv' \
  "$AGENT_DIR/tools.json"
```

`/models` lists model routes, such as a Codex model, under `.models` with the same fields.

## Pick a route by service

Pick routes by their `service` field, not by their names. Operators choose
the names. A route with `account_selected: false` refuses calls until the
operator selects an account for your agent. This picks your first GitHub
route that has one:

<!-- uat:step pick -->
```sh
export ROUTE="$(jq -r \
  '[.tools[] | select(.service == "github" and .account_selected)][0].name' \
  "$AGENT_DIR/tools.json")"
echo "$ROUTE"
```

If `ROUTE` is `null`, your agent has no GitHub route. Ask your operator for a
grant.

## Make your first call

Call `$LOCKSMITH_URL/api/<route>/<path>`, with the service's own path after
the route name. Send your Locksmith token, not a service token.

Name a repository and a commit that the route can read. Use your own values:

<!-- uat:step repo -->
```sh
export GITHUB_REPO="example-org/demo"
export COMMIT_SHA="3f1c9e0d5b7a2c4e6f8091a3b5c7d9e1f2a4b6c8"
```

List the check runs of the commit:

<!-- uat:step call -->
```sh
curl -sS -o "$AGENT_DIR/check-runs.json" -w 'HTTP %{http_code}\n' \
  -H "Authorization: Bearer $LOCKSMITH_TOKEN" \
  -H 'Accept: application/vnd.github+json' \
  "$LOCKSMITH_URL/api/$ROUTE/repos/$GITHUB_REPO/commits/$COMMIT_SHA/check-runs"
jq -r '.check_runs[] | [.name, .conclusion] | @tsv' "$AGENT_DIR/check-runs.json"
```

`HTTP 200` and a list of check runs means it works. Locksmith removed your
token and sent the GitHub credential that the operator set up for your agent.

## Read a refusal

When Locksmith refuses a call, the JSON body has an `error` object. Your
code should branch on `error.code`. The `message` is for people and can
change.

This call names a route your agent has no grant for:

<!-- uat:step refusal -->
```sh
curl -sS -o "$AGENT_DIR/refusal.json" -w 'HTTP %{http_code}\n' \
  -H "Authorization: Bearer $LOCKSMITH_TOKEN" \
  "$LOCKSMITH_URL/api/no-such-route/"
jq -r '.error.code' "$AGENT_DIR/refusal.json"
```

It prints `HTTP 403` and `tool_not_allowed`. The codes you will meet most:

| Status | Code | Meaning | What to do |
|---|---|---|---|
| 401 | `invalid_credential` | Your token is missing, wrong or expired, or the operator revoked your agent | Check the token file. Ask the operator. |
| 403 | `tool_not_allowed` | Your agent has no grant or account binding for this route name, or the operator removed the route | Check the name in `/tools`. Ask the operator for a grant. |
| 404 | `tool_not_found` | You have a grant, but the operator disabled the route | Fetch `/tools` again. Ask the operator. |
| 403 | `request_not_allowed` | The route's request policy refuses this method and path | Read the route's request policy in `/skill`. Don't retry. |
| 503 | `credential_unresolved` | Locksmith can't load the service credential for this route | Tell the operator. Retry later. |

A name outside your grants gets 403 whether or not the route exists. This
way a caller can't learn which routes exist.

Error bodies from the service pass through unchanged. GitHub sends its own
`message` field, and some services, such as Codex, also use `error.code`.
Treat a code as Locksmith's only when the wire contract lists it. The
[error envelope](../reference/error-envelope.md) and the
[wire contract](../reference/wire-contract.md) list every code.

## Install the skills

Some agent runtimes load skills from a directory, in the Agent Skills
format. Each skill is a directory with a `SKILL.md` file. Locksmith ships
the generic skill `locksmith` and one skill per service, such as
`locksmith-github`.

These copies are the same for every deployment. Your routes and grants come
only from the personalized `/skill` and from `/tools`.

Set `SKILLS_DIR` to your runtime's skills directory. Claude Code uses
`~/.claude/skills`:

<!-- uat:step skills-dir -->
```sh
export SKILLS_DIR="${SKILLS_DIR:-$HOME/.claude/skills}"
mkdir -p "$SKILLS_DIR"
```

### Copy them from the repository

This way needs no running daemon. Clone the repository at the tag of your
Locksmith release, such as `v3.0.0`. The `version` field of `GET /version`
names the release, without the `v`:

```sh
git clone --depth 1 --branch v3.0.0 \
  https://github.com/SentientSwarm/agent-locksmith "$HOME/agent-locksmith"
```

Copy the generic skill and the skills of the services you use:

<!-- uat:step copy -->
```sh
export LOCKSMITH_SRC="${LOCKSMITH_SRC:-$HOME/agent-locksmith}"
cp -R "$LOCKSMITH_SRC/skills/locksmith" "$LOCKSMITH_SRC/skills/locksmith-github" \
  "$SKILLS_DIR/"
ls "$SKILLS_DIR/locksmith" "$SKILLS_DIR/locksmith-github"
```

Check that your copy matches the daemon's release:

<!-- uat:step compare -->
```sh
curl -fsS "$LOCKSMITH_URL/skill/locksmith-github" \
  | cmp - "$SKILLS_DIR/locksmith-github/SKILL.md" && echo "locksmith-github matches"
```

### Fetch them from Locksmith

`GET /skill/<name>` serves each skill without a token. This way always
matches the daemon's release:

<!-- uat:step fetch -->
```sh
for name in locksmith locksmith-github; do
  mkdir -p "$SKILLS_DIR/$name"
  curl -fsS "$LOCKSMITH_URL/skill/$name" -o "$SKILLS_DIR/$name/SKILL.md"
done
head -n 3 "$SKILLS_DIR/locksmith-github/SKILL.md"
```

The fetched `locksmith` skill includes the reference pages `http.md`,
`http-repair.md` and `native-mcp.md` in one file. `personal-http.md` appears
only in your personalized `/skill`. Fetch the skills
again after the operator upgrades Locksmith.

## Next steps

- [`/skill` reference](../reference/skill-reference.md): the generic and
  personalized forms, and the service guides.
- [HTTP services](http-services.md): build calls from discovery and its
  request policies.
- [Native MCP](native-mcp.md): call reviewed MCP tools through Locksmith.
- Examples in [curl](examples/curl.md), [Python](examples/python.md) and
  [TypeScript](examples/typescript.md).
