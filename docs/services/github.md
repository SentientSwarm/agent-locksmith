# GitHub

Locksmith holds a GitHub token and presents it for your agents. Agents call
GitHub's REST API and git over HTTPS with their own Locksmith bearer. They
never see the token. A request policy on each route decides which calls
reach GitHub.

This page is for the operator. The agent side is the
[`locksmith-github` skill](../../skills/locksmith-github/SKILL.md), which
Locksmith serves at `/skill/locksmith-github` and inlines into each agent's
`/skill`.

## Credential modes

GitHub offers two kinds of personal access token. Neither one fits every
agent, so pick by what the agent must do. Each mode below says what it
widens.

### Fine-grained token per organization

A fine-grained token belongs to one organization and lists its repositories
and permissions. Create one per organization and put it on a route named
`github-api-<org>`. GitHub enforces the scope, so the route needs no deny
list.

It widens the least, as long as the token holds only the permissions agents
need. Its gap: fine-grained tokens have no Checks permission, so check-run
reads of private repositories return `403`. Use this mode when agents don't
read CI results.

### Classic `repo` token fenced by a deny list

A classic token with the `repo` scope reads check runs. It also reaches every
repository and organization its user can, with admin rights where the user
has them. This page's setup puts it behind `* /**` and the recommended deny
list. The list refuses every `DELETE`, edits to the repository's own
settings (`PATCH /repos/{owner}/{repo}`) and transfers. It refuses hooks,
deploy keys and collaborators, and Actions, Dependabot and Codespaces
secrets. It refuses Actions variables, permissions and runners, environments
and rulesets. It refuses every write under `/branches/`, such as protection
or a rename. It refuses every call under `/orgs/` and `/organizations/`,
every call under `/repositories/`, and user writes. It refuses every call to
`/graphql`.

The list doesn't cover every GitHub setting, such as Pages or topics. Add a
deny rule for each one you want to keep from agents.

This is the main route. It widens the most, and the deny list is what fences
it. Grant it only to agents you trust to write code.

**GraphQL.** The recommended list refuses every call to `/graphql`. One GraphQL
request can carry any mutation, so a request policy can't fence it by path.
Agents use the REST API instead, as their skill tells them. The cost: tools
built on GraphQL, such as `gh pr create`, fail on this route. If an agent
needs them, give it a fine-grained route instead. There GitHub bounds GraphQL
by the token's permissions, but the agent can't read check runs.

### Checks-only route

An agent that only triages failing builds needs six reads. Put a classic
token on a `github-checks-<org>` route that allows only those reads.
[Journey 11](../guide/11-route-request-policy.md) builds this route step by
step. It widens nothing beyond check runs and suites in one organization.

### Git over HTTPS

Git uses `https://github.com`, not the API host, so it needs its own route,
`github-git-<org>`. Locksmith sends the token as
`Authorization: Basic x-access-token:<token>`, base64-encoded. Large
repositories need room. The setup raises the request body limit to 128 MiB,
so Locksmith refuses a larger push. It raises the request timeout to 1800
seconds for long clones and pushes.

The git route widens to whatever the token can push. A request policy sees
only `GET` and `POST` on the repository, so it can't refuse a force-push or a
branch deletion. Use GitHub branch protection for those.

### Several organizations

Create one route pair per organization: `github-api-<org>` and
`github-git-<org>`. Repeat Steps 1 to 7 below with a new `GITHUB_ORG`. Then
give your agents the new routes, as Step 8 describes for an existing agent.
Agents find each pair in `/tools`.

A classic token reaches every organization its user belongs to, whatever the
route is called. To hold a route to one organization, use a fine-grained
token, or a classic token of a user that belongs only to that organization.

Some deployments give each organization its own host name, such as
`example-org.github.example.com`, in front of Locksmith. That is a deployment
pattern. Locksmith ships no configuration for it.

### Public repositories

An agent that reads only public repositories needs no token. Without one,
GitHub allows 60 requests an hour from the address Locksmith's traffic leaves
from. A fine-grained token with public read access raises that to the
token user's own limit, 5,000 requests an hour on github.com.

### GitHub Enterprise Server

Use your server's URLs: `https://<host>/api/v3` for the API route and
`https://<host>` for the git route. Locksmith infers the service only for
`api.github.com`. The setup sets `--metadata service=github` on every route,
so agents get the GitHub skill on any host.

## Set up the main route pair

These steps create a classic-token API route with the recommended deny list
and a git route for one organization. Then they grant both to an agent.

Before you start, you need:

- Locksmith running with the sealing key, as in
  [journey 3](../guide/03-credential-custody.md#start-the-daemon-with-the-key).
- The operator CLI, `curl` and `jq`.
- A classic token with the `repo` scope, saved in
  `$LOCKSMITH_HOME/github-token`. Only you may read the file.

Keep the token out of shell history and process listings. Paste it into an
editor, or pipe it from your secret manager.

### Step 1/8: Name the organization and its routes

Keep `GITHUB_ORG` spelled exactly as GitHub does. Request policies match
paths case-sensitively. Route names take only lower-case letters, digits and
`-`:

<!-- uat:step names -->
```sh
export GITHUB_ORG="example-org"
org="$(printf '%s' "$GITHUB_ORG" | tr '[:upper:]' '[:lower:]')"
export API_ROUTE="github-api-$org" GIT_ROUTE="github-git-$org"
```

### Step 2/8: Create the API route

<!-- uat:step api-route -->
```sh
locksmith tool put "$API_ROUTE" \
  --upstream "${GITHUB_API_URL:-https://api.github.com}" \
  --auth none --broker --no-identity-header --egress direct \
  --metadata service=github \
  --description "GitHub REST API for $GITHUB_ORG. Deletions, repository admin, secrets and GraphQL are refused." \
  > /dev/null
```

It is a broker route: every agent on it uses the route's one key.
`--no-identity-header` keeps the caller's id out of requests to GitHub.

### Step 3/8: Seal the token as the API route's key

<!-- uat:step api-key -->
```sh
locksmith tool set-key "$API_ROUTE" < "$LOCKSMITH_HOME/github-token"
```

Locksmith sends it as `Authorization: Bearer <token>`. The command prints a
reference, never the value.

### Step 4/8: Fence the API route with the recommended deny list

<!-- uat:step api-policy -->
```sh
locksmith tool request-policy "$API_ROUTE" --allow '* /**' \
  --deny 'DELETE /**' \
  --deny 'PATCH /repos/*/*' \
  --deny 'POST /repos/*/*/transfer' \
  --deny '* /repos/*/*/hooks/**' \
  --deny '* /repos/*/*/keys/**' \
  --deny '* /repos/*/*/collaborators/**' \
  --deny '* /repos/*/*/actions/secrets/**' \
  --deny '* /repos/*/*/actions/variables/**' \
  --deny '* /repos/*/*/actions/permissions/**' \
  --deny '* /repos/*/*/actions/runners/**' \
  --deny '* /repos/*/*/dependabot/secrets/**' \
  --deny '* /repos/*/*/codespaces/secrets/**' \
  --deny '* /repos/*/*/environments/**' \
  --deny 'PUT,POST,PATCH,DELETE /repos/*/*/branches/**' \
  --deny '* /repos/*/*/rulesets/**' \
  --deny '* /orgs/**' \
  --deny '* /organizations/**' \
  --deny 'PUT,POST,PATCH,DELETE /user/**' \
  --deny '* /repositories/**' \
  --deny '* /graphql' \
  > /dev/null
```

A request passes when it matches no deny rule and its path is canonical.
Locksmith refuses any `%`-escape, empty, `.` or `..` segment, trailing slash
and method-override header. GitHub serves aliases by numeric id:
`/repositories/<id>` for `/repos/<owner>/<repo>`, and `/organizations/<id>`
for `/orgs/<org>`. The list fences both. The
[rule reference](../reference/cli-reference.md#route-request-policy) explains
the syntax.

### Step 5/8: Create the git route

<!-- uat:step git-route -->
```sh
locksmith tool put "$GIT_ROUTE" \
  --upstream "${GITHUB_URL:-https://github.com}" \
  --auth none --broker --no-identity-header --egress direct \
  --metadata service=github --body-limit 134217728 --timeout-request 1800 \
  --description "git over HTTPS for $GITHUB_ORG repositories." \
  > /dev/null
```

### Step 6/8: Seal the token as the git route's Basic credential

<!-- uat:step git-key -->
```sh
{ printf 'Basic '
  printf 'x-access-token:%s' "$(cat "$LOCKSMITH_HOME/github-token")" | base64 | tr -d '\n'
} | locksmith tool set-key "$GIT_ROUTE" --header Authorization
```

The token passes through a pipe and shell builtins. No program receives it
as an argument.

### Step 7/8: Hold the git route to the organization

<!-- uat:step git-policy -->
```sh
locksmith tool request-policy "$GIT_ROUTE" --allow "GET,POST /$GITHUB_ORG/**" > /dev/null
```

### Step 8/8: Grant an agent both routes

<!-- uat:step agent -->
```sh
umask 077
locksmith --format json agent register --name repo-bot \
  --allowlist "$API_ROUTE,$GIT_ROUTE" > "$LOCKSMITH_HOME/repo-bot.json"
export REPO_BOT_ID="$(jq -r .public_id "$LOCKSMITH_HOME/repo-bot.json")"
export REPO_BOT_TOKEN="$(jq -r .token "$LOCKSMITH_HOME/repo-bot.json")"
locksmith agent set-credential "$REPO_BOT_ID" "$API_ROUTE" --broker > /dev/null
locksmith agent set-credential "$REPO_BOT_ID" "$GIT_ROUTE" --broker > /dev/null
```

Hand the agent its token, then delete `repo-bot.json`. For an agent you
already have, add both routes with
[`agent modify --allowlist`](../reference/cli-reference.md#agent--agent-management-operator).
That flag replaces the whole list, so name every route the agent keeps. Then
run the two `set-credential` lines.

## Verify an agent call

Run these as the agent, with its token. Name a repository in the
organization and a branch with changes to propose:

<!-- uat:step discover -->
```sh
export GITHUB_REPO="demo" PR_BRANCH="docs-fix"
curl -fsS -H "Authorization: Bearer $REPO_BOT_TOKEN" \
  "http://127.0.0.1:$LOCKSMITH_PORT/tools" \
  | jq -r '.tools[] | select(.service == "github") | [.name, .skill] | @tsv'
```

Both routes list `/skill/locksmith-github`. Open a pull request from the
branch:

<!-- uat:step pull -->
```sh
jq -n --arg head "$PR_BRANCH" \
  '{title: "Locksmith route check", head: $head, base: "main"}' \
  | curl -fsS -X POST -H "Authorization: Bearer $REPO_BOT_TOKEN" \
      -H 'Accept: application/vnd.github+json' --data-binary @- \
      "http://127.0.0.1:$LOCKSMITH_PORT/api/$API_ROUTE/repos/$GITHUB_ORG/$GITHUB_REPO/pulls" \
  | jq -r '.html_url'
```

Close it on GitHub when you're done. Then send an empty push through the git
route. It updates no branch:

<!-- uat:step push -->
```sh
printf '0000' | curl -fsS -o /dev/null -w 'HTTP %{http_code}\n' -X POST \
  -H "Authorization: Bearer $REPO_BOT_TOKEN" \
  -H 'Content-Type: application/x-git-receive-pack-request' --data-binary @- \
  "http://127.0.0.1:$LOCKSMITH_PORT/api/$GIT_ROUTE/$GITHUB_ORG/$GITHUB_REPO.git/git-receive-pack"
```

`HTTP 200` means the route admitted the push. Last, see the deny list refuse
GraphQL before anything reaches GitHub:

<!-- uat:step refused -->
```sh
curl -sS -w '\nHTTP %{http_code}\n' -X POST \
  -H "Authorization: Bearer $REPO_BOT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"query":"query { viewer { login } }"}' \
  "http://127.0.0.1:$LOCKSMITH_PORT/api/$API_ROUTE/graphql"
```

The answer is `403` with `request_not_allowed`.

## Permissions

What each agent operation needs, and what the main route pair does with it:

| Agent operation | GitHub request | Fine-grained permission | Request policy on the main route pair |
|---|---|---|---|
| Read code | `GET /repos/{owner}/{repo}/contents/{path}`, git fetch | Contents: read | allowed by `* /**`; git by `GET,POST /<org>/**` |
| Open a pull request | `POST /repos/{owner}/{repo}/pulls` | Pull requests: write | allowed by `* /**` |
| Comment on an issue or pull request | `POST /repos/{owner}/{repo}/issues/{number}/comments` | Issues: write, or Pull requests: write | allowed by `* /**` |
| Read check runs | `GET /repos/{owner}/{repo}/commits/{ref}/check-runs` | none exists, so `403` | allowed by `* /**` |
| Push | git `POST /{owner}/{repo}.git/git-receive-pack` | Contents: write | allowed by `GET,POST /<org>/**` on the git route |
| Merge a pull request | `PUT /repos/{owner}/{repo}/pulls/{number}/merge` | Contents: write | allowed by `* /**`; use branch protection to require review |
| Delete a branch through the API | `DELETE /repos/{owner}/{repo}/git/refs/heads/{branch}` | Contents: write | refused by `DELETE /**` |
| Force-update a branch through the API | `PATCH /repos/{owner}/{repo}/git/refs/heads/{branch}` | Contents: write | allowed by `* /**`; use branch protection |
| Change repository settings | `PATCH /repos/{owner}/{repo}` | Administration: write | refused by `PATCH /repos/*/*` |
| Add a webhook or deploy key | `POST /repos/{owner}/{repo}/hooks`, `.../keys` | Webhooks or Administration: write | refused by the `hooks` and `keys` rules |
| Read or set Actions secrets and variables | `.../actions/secrets/...`, `.../actions/variables/...` | Secrets or Variables | refused by the `actions/secrets` and `actions/variables` rules |
| Set Dependabot or Codespaces secrets | `.../dependabot/secrets/...`, `.../codespaces/secrets/...` | Dependabot secrets or Codespaces secrets | refused by the `dependabot/secrets` and `codespaces/secrets` rules |
| Register a self-hosted runner | `POST .../actions/runners/registration-token` | Administration: write | refused by the `actions/runners` rule |
| Delete a label, reaction or comment | `DELETE .../labels/{name}` and similar | Issues: write | refused by `DELETE /**` |
| Any GraphQL query or mutation | `POST /graphql` | the token's permissions | refused by `* /graphql` |

Every refused operation returns `403 request_not_allowed` and writes a
`request_policy_denied` audit row. Nothing reaches GitHub.

## Gotchas

- **A `404` can mean "hidden".** GitHub answers `404` for a private
  repository the token can't see. Check the token's repository access first.
- **Paths must be canonical.** A path segment may hold only letters, digits,
  `-`, `.`, `_` and `~`. So a file or label name with a space, or a
  cross-fork compare with `:`, can't be reached through a route with a policy.
- **Fine-grained tokens can't read checks.** Check-run reads return `403`
  with "Resource not accessible by personal access token".
- **Organizations with SAML single sign-on** need the classic token
  authorized for them. Use "Configure SSO" on the token's GitHub page.
- **Agents share the token's rate limit.** On github.com, GitHub allows the
  token's user 5,000 requests an hour across all their tokens. Every agent on the route
  counts against it.
- **Tokens expire.** Seal the new token with Steps 3 and 6. Agents need no
  change.
- **Policy paths are case-sensitive.** `example-org` doesn't match
  `Example-Org`. Spell the organization as GitHub does.
- **Deny rules can't name an owner or repo.** GitHub ignores case in owner
  and repo names, so `/repos/EXAMPLE-ORG/x` reaches `example-org/x`. Write `*`
  in those segments of a deny rule. GitHub matches its fixed path words
  (`repos`, `hooks`, `pulls`) case-sensitively, so those are safe.
- **Two different `403`s.** Locksmith's carries `error.code`. GitHub's carries
  `message`. It means the token lacks a permission or SSO authorization, or
  hit a rate limit. Rate limits can also return `429`.

## Checklist

- [ ] One route pair per organization: `github-api-<org>` and `github-git-<org>`.
- [ ] Each token sits in a file only you can read, or in your secret manager.
- [ ] A classic-token API route carries the recommended deny list.
- [ ] The git route allows only `GET,POST /<org>/**`.
- [ ] GitHub branch protection guards the branches agents may not change.
- [ ] Every GitHub route sets `--metadata service=github`.
- [ ] Each agent has a grant and a `--broker` selection on both routes.
- [ ] An agent's `/tools` lists both routes with `/skill/locksmith-github`.

## Links

- [All services](README.md)
- [Journey 11: restrict a route with a request policy](../guide/11-route-request-policy.md)
- [Request policy rule reference](../reference/cli-reference.md#route-request-policy)
- [Sealed credentials and the sealing key](../guide/03-credential-custody.md)
- [The `locksmith-github` skill](../../skills/locksmith-github/SKILL.md)
- [Glossary](../reference/glossary.md)
