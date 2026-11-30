# Quickstart: your first agent call

In three steps you will start Locksmith, give it a GitHub token and let an
agent read check runs through it. The agent never sees the token. With the release
downloads it takes about ten minutes.

## How it works

```text
agent ── its own Locksmith token ──▶ Locksmith ── your GitHub token ──▶ GitHub
  1. The agent fetches /skill and learns its routes and how to call them.
  2. It calls /api/<route>/<path> with its own token.
  3. Locksmith checks the agent's grant, its account binding and the route's request policy.
  4. Locksmith adds the sealed GitHub token and forwards the request.
  5. GitHub's answer goes back to the agent, which never held the token.
```

An operator manages Locksmith through a local admin socket with the
`locksmith` command. Agents use HTTP on one port.

## Prerequisites

- Linux or macOS. Releases cover Linux and Macs with Apple silicon. On other
  platforms, build from source with Rust 1.94.0.
- `curl`, `jq` and `openssl`.
- A classic GitHub personal access token with the `repo` scope.
- A GitHub repository that the token can read.
- The full SHA of a commit in that repository with check runs.

The examples use `example-org/demo`. Use your own organization or user
name, repository and commit.

## Step 1/3: Install and start Locksmith

Download both programs from the latest release into `~/bin`, as
[journey 1](01-install.md#install-the-binaries) shows. Or build them in a
source checkout and copy them there:

```sh
cargo +1.94.0 build --locked --release --bins
mkdir -p ~/bin && cp target/release/locksmith target/release/locksmithd ~/bin/
export PATH="$HOME/bin:$PATH"
```

Check that your shell finds both:

<!-- uat:step versions -->
```sh
locksmith --version
locksmithd --version
```

Choose a private directory for this instance and the port agents use:

<!-- uat:step home -->
```sh
export LOCKSMITH_HOME="$HOME/locksmith"
export LOCKSMITH_PORT="${LOCKSMITH_PORT:-9200}"
export LOCKSMITH_SOCKET="$LOCKSMITH_HOME/admin.sock"
mkdir -p "$LOCKSMITH_HOME"
chmod 700 "$LOCKSMITH_HOME"
```

Run the home block in every terminal you open.

Create an operator token and a sealing key. The token goes to a file only
you can read. The sealing key encrypts credentials at rest. Run this block
once only: a second run replaces both, and the running daemon rejects the new token.

<!-- uat:step keys -->
```sh
umask 077
locksmith bootstrap-operator --name admin \
  > "$LOCKSMITH_HOME/operators.yaml" \
  2> "$LOCKSMITH_HOME/operator-token.txt"
eval "$(grep 'export LOCKSMITH_OP_TOKEN=' "$LOCKSMITH_HOME/operator-token.txt")"
openssl rand -base64 32 > "$LOCKSMITH_HOME/credential-sealing.key"
test -n "$LOCKSMITH_OP_TOKEN" && echo "operator token loaded"
```

Write a minimal configuration. It serves agents on loopback and keeps the
database in your directory:

<!-- uat:step config -->
```sh
cat > "$LOCKSMITH_HOME/config.yaml" <<EOF
listen:
  host: "127.0.0.1"
  port: $LOCKSMITH_PORT
  auth_mode: bearer
  admin_socket:
    path: "$LOCKSMITH_HOME/admin.sock"
operator_credentials_path: "$LOCKSMITH_HOME/operators.yaml"
database:
  path: "$LOCKSMITH_HOME/locksmith.db"
tools: []
EOF
```

A packaged install may hold a seed catalog at `/etc/locksmith/seed/catalog.yaml`.
The daemon imports it at start. To skip it, set `LOCKSMITH_SEED_PATH=""`
in the daemon's environment before you start it.

Start the daemon with the sealing key. Leave it running in its own terminal:

<!-- uat:step start bg -->
```sh
LOCKSMITH_CREDENTIAL_SEALING_KEY="$(cat "$LOCKSMITH_HOME/credential-sealing.key")" \
  locksmithd --config "$LOCKSMITH_HOME/config.yaml"
```

Open another terminal and run the home block there. Then put `~/bin` on
your `PATH`, load the operator token from its file and check that the
daemon is ready:

<!-- uat:step ready -->
```sh
export PATH="$HOME/bin:$PATH"
eval "$(grep 'export LOCKSMITH_OP_TOKEN=' "$LOCKSMITH_HOME/operator-token.txt")"
curl -fsS "http://127.0.0.1:$LOCKSMITH_PORT/readyz"; echo
```

## Step 2/3: Connect GitHub and enrol an agent

Save your GitHub token in a file only you can read. Use an editor or your
secret manager, so the token stays out of shell history:

```sh
umask 077
"${EDITOR:-vi}" "$LOCKSMITH_HOME/github-token"
```

Name your organization, repository and commit. Spell `GITHUB_ORG` exactly
as GitHub does, because request policies match paths case-sensitively. Route
names take only lower-case letters, digits and `-`:

<!-- uat:step names -->
```sh
export GITHUB_ORG="example-org" GITHUB_REPO="demo"
export COMMIT_SHA="3f1c9e0d5b7a2c4e6f8091a3b5c7d9e1f2a4b6c8"
export ROUTE="github-checks-$(printf '%s' "$GITHUB_ORG" | tr '[:upper:]' '[:lower:]')"
```

Create the route and seal the token as its key. Locksmith prints a
reference, never the token:

<!-- uat:step route -->
```sh
locksmith tool put "$ROUTE" \
  --upstream "${GITHUB_API_URL:-https://api.github.com}" \
  --auth none --broker --no-identity-header --egress direct \
  --metadata service=github \
  --description "Read-only GitHub check runs and suites for $GITHUB_ORG." \
  > /dev/null
locksmith tool set-key "$ROUTE" < "$LOCKSMITH_HOME/github-token"
```

A `repo` token can also push and change settings. Let agents use only the
six check-run and check-suite reads:

<!-- uat:step policy -->
```sh
locksmith tool request-policy "$ROUTE" \
  --allow "GET,HEAD /repos/$GITHUB_ORG/*/commits/*/check-runs" \
  --allow "GET,HEAD /repos/$GITHUB_ORG/*/commits/*/check-suites" \
  --allow "GET,HEAD /repos/$GITHUB_ORG/*/check-runs/*" \
  --allow "GET,HEAD /repos/$GITHUB_ORG/*/check-runs/*/annotations" \
  --allow "GET,HEAD /repos/$GITHUB_ORG/*/check-suites/*" \
  --allow "GET,HEAD /repos/$GITHUB_ORG/*/check-suites/*/check-runs" \
  > /dev/null
```

Register an agent with a grant for the route, then select the route's key
for it. Run this block once: agent names are unique, so a second run fails
and empties `quickstart-bot.json`.

<!-- uat:step agent -->
```sh
locksmith --format json agent register --name quickstart-bot --allowlist "$ROUTE" \
  > "$LOCKSMITH_HOME/quickstart-bot.json"
export AGENT_ID="$(jq -r .public_id "$LOCKSMITH_HOME/quickstart-bot.json")"
export AGENT_TOKEN="$(jq -r .token "$LOCKSMITH_HOME/quickstart-bot.json")"
locksmith agent set-credential "$AGENT_ID" "$ROUTE" --broker
```

Hand the agent its token and the Locksmith URL, then delete
`quickstart-bot.json`.

## Step 3/3: Call GitHub as the agent

The agent needs only two values. Set them in the agent's environment:

<!-- uat:step agent-env -->
```sh
export LOCKSMITH_URL="http://127.0.0.1:$LOCKSMITH_PORT"
export LOCKSMITH_TOKEN="$AGENT_TOKEN"
```

Fetch the agent's skill. It lists the agent's routes and includes a guide
for each service it can reach:

<!-- uat:step skill -->
```sh
curl -fsS -H "Authorization: Bearer $LOCKSMITH_TOKEN" "$LOCKSMITH_URL/skill" \
  > "$LOCKSMITH_HOME/skill.md"
grep '^## Service guide' "$LOCKSMITH_HOME/skill.md"
```

Give `$LOCKSMITH_HOME/skill.md` to your agent as its instructions. Then make one call as the
agent: list the check runs of the commit.

<!-- uat:step call -->
```sh
curl -sS -o "$LOCKSMITH_HOME/check-runs.json" -w 'HTTP %{http_code}\n' \
  -H "Authorization: Bearer $LOCKSMITH_TOKEN" \
  -H 'Accept: application/vnd.github+json' \
  "$LOCKSMITH_URL/api/$ROUTE/repos/$GITHUB_ORG/$GITHUB_REPO/commits/$COMMIT_SHA/check-runs"
jq -r '.check_runs[] | [.name, .conclusion] | @tsv' "$LOCKSMITH_HOME/check-runs.json"
```

`HTTP 200` and a list of check runs means it works. Locksmith sent your
GitHub token, and the agent sent only its own.

If the call fails, the JSON body names the cause in `error.code`:

| Status | Code | Meaning |
|---|---|---|
| 401 | `invalid_credential` | the agent's token is missing or wrong |
| 403 | `tool_not_allowed` | the route name is wrong, the agent has no grant for it, or it has no `--broker` selection |
| 403 | `request_not_allowed` | the request policy doesn't allow this method and path |
| 503 | `credential_unresolved` | the route has no key, or the daemon started without the sealing key |

GitHub's own errors carry a `message` field and no `error.code`:

- A `404` means a wrong organization or repository name, or a token that
  can't read the repository.
- A `422` means GitHub doesn't know the commit SHA.
- A `403` can mean the organization uses SAML single sign-on. See the
  [GitHub gotchas](../services/github.md#gotchas) for SSO and more.

When everything works, delete `operator-token.txt` and `github-token`.
Keep the operator token in your password manager. In a new terminal, export
`LOCKSMITH_OP_TOKEN` from there instead of from the file. Locksmith keeps
the GitHub token sealed in its database. The sealing key file still sits
next to the database: [journey 3](03-credential-custody.md) shows how to
keep it in a secret manager.

## Next steps

- Connect the services Locksmith supports: [GitHub, Slack and
  Linear](../services/README.md).
- Wire your own agent with the
  [agent developer quickstart](../agents/quickstart.md).
- Learn each task in depth through the journeys:
  1. [Install and first run](01-install.md)
  2. [Connect an HTTP service](02-http-service.md)
  3. [Keep credentials in Locksmith](03-credential-custody.md)
  4. [Enrol agents](04-enrol-agents.md)
  5. [Connect an MCP service](05-mcp-service.md)
  6. [Connect an OAuth service](06-oauth-service.md)
  7. [Audit and monitor](07-audit-and-monitor.md)
  8. [Day-two operations](08-operate.md)
  9. [Deploy to an Incus edge](09-incus-edge.md)
  10. [Egress, inspection and rate limits](10-egress-inspection-limits.md)
  11. [Restrict a route with a request policy](11-route-request-policy.md)
