# Restrict a route with a request policy

A credential often reaches far more of an API than an agent needs. A
**request policy** on a route names the methods and paths agents may call
through it. Locksmith refuses everything else with `403 request_not_allowed`
before it resolves the credential or sends anything upstream, so an agent
can use only the part of the credential's reach that the policy allows.

This journey's one worked example is a read-only route to GitHub's checks
API. An agent that triages failing builds needs to read check runs and
their annotations for a commit; it does not need to comment, push or change
settings. A classic personal access token with the `repo` scope reads
checks, but it can also do all of those things. You will put that token
behind a route that allows only the six checks read endpoints for one
organization, then call it as an agent and watch a write be refused.

Start from [journey 1](01-install.md) with the operator credential and
configuration written, and the daemon stopped. You also need the sealing
key from [journey 3](03-credential-custody.md#create-a-sealing-key), plus
`curl` and `jq`.

Setup and tradeoff guidance for GitHub itself (which token type to choose,
fine-grained tokens against a classic token plus a policy, and a
recommended deny list for a broader route) is on the
[GitHub service page](../services/github.md). This page shows the mechanism.
The full rule syntax is in the
[route request policy reference](../reference/cli-reference.md#route-request-policy).

## Start the daemon with the sealing key

The route keeps the token in Locksmith's sealed store, so the daemon needs
the sealing key:

<!-- uat:step start bg -->
```sh
LOCKSMITH_CREDENTIAL_SEALING_KEY="$(cat "$LOCKSMITH_HOME/credential-sealing.key")" \
  locksmithd --config "$LOCKSMITH_HOME/config.yaml"
```

## Save the token in a file

Create a classic personal access token in GitHub (Settings, Developer
settings, Personal access tokens) and save it to a file only you can read.
Keep it out of shell history and process listings: paste it into an editor,
or pipe it from your secret manager:

```sh
umask 077
$EDITOR "$LOCKSMITH_HOME/github-token"
```

Name the organization and repository you want checks for. The examples use
`example-org/demo` and one commit on it; use your own. Keep `GITHUB_ORG`
spelled exactly as GitHub does, capitals included: policy paths match
case-sensitively. Route names take only lower-case letters, digits and `-`,
so the last line lower-cases the organization for `CHECKS_ROUTE`:

<!-- uat:step names -->
```sh
export GITHUB_ORG="example-org" GITHUB_REPO="demo"
export COMMIT_SHA="3f1c9e0d5b7a2c4e6f8091a3b5c7d9e1f2a4b6c8"
export CHECKS_ROUTE="github-checks-$(printf '%s' "$GITHUB_ORG" | tr '[:upper:]' '[:lower:]')"
```

## Create the route and seal the token

Create one route per organization, `github-checks-<org>`. It is a
**broker** route: Locksmith presents one route-level key, the sealed token,
for every agent that uses it, and an agent selects the route itself rather
than an account of its own. `--no-identity-header` keeps Locksmith from
sending GitHub the caller's id. The description tells agents how to use the
route:

<!-- uat:step route -->
```sh
locksmith tool put "$CHECKS_ROUTE" \
  --upstream "${GITHUB_API_URL:-https://api.github.com}" \
  --auth none --broker --no-identity-header --egress direct \
  --description "Read-only GitHub check runs and suites for $GITHUB_ORG. Use a full commit SHA: list check-runs for the commit, then read annotations of the failing run." \
  > /dev/null
locksmith tool set-key "$CHECKS_ROUTE" < "$LOCKSMITH_HOME/github-token"
```

![The token is sealed; Locksmith returns a reference](img/11-route-request-policy/route.svg)

`set-key` reads the token from standard input and returns a reference,
never the value. `--egress direct` connects straight to GitHub; on a host
whose egress is controlled, use `--egress proxied` as in
[journey 10](10-egress-inspection-limits.md#choose-how-traffic-leaves).

## Allow only the checks reads

Set the policy: `GET` and `HEAD` on the six read endpoints of GitHub's
check runs and check suites APIs. Annotations say why a check failed. The
organization is a literal segment, so this route cannot read another
organization's repositories with the same token. Double quotes keep the
shell from expanding `*` while still filling in `$GITHUB_ORG`:

<!-- uat:step policy -->
```sh
locksmith tool request-policy "$CHECKS_ROUTE" \
  --allow "GET,HEAD /repos/$GITHUB_ORG/*/commits/*/check-runs" \
  --allow "GET,HEAD /repos/$GITHUB_ORG/*/commits/*/check-suites" \
  --allow "GET,HEAD /repos/$GITHUB_ORG/*/check-runs/*" \
  --allow "GET,HEAD /repos/$GITHUB_ORG/*/check-runs/*/annotations" \
  --allow "GET,HEAD /repos/$GITHUB_ORG/*/check-suites/*" \
  --allow "GET,HEAD /repos/$GITHUB_ORG/*/check-suites/*/check-runs"
```

![The stored policy: six allow rules, no deny rules](img/11-route-request-policy/policy.svg)

The policy applies at once, to every agent, without a restart. A request
passes only if it matches an allow rule and no deny rule; this policy needs
no deny rules. `--show` prints it again and `--clear` removes it.

## Let an agent use the route

Register an agent allowed to use the route and select the route's key for
it with `--broker`:

<!-- uat:step agent -->
```sh
locksmith --format json agent register --name ci-triage-bot --allowlist "$CHECKS_ROUTE" \
  > "$LOCKSMITH_HOME/ci-triage-bot.json"
export TRIAGE_BOT_ID="$(jq -r .public_id "$LOCKSMITH_HOME/ci-triage-bot.json")"
export TRIAGE_BOT_TOKEN="$(jq -r .token "$LOCKSMITH_HOME/ci-triage-bot.json")"
locksmith agent set-credential "$TRIAGE_BOT_ID" "$CHECKS_ROUTE" --broker
```

Hand the agent its token, then delete `ci-triage-bot.json`. The agent can
see the route, its description and its policy:

<!-- uat:step discover -->
```sh
curl -fsS -H "Authorization: Bearer $TRIAGE_BOT_TOKEN" \
  "http://127.0.0.1:$LOCKSMITH_PORT/tools" \
  | jq --arg r "$CHECKS_ROUTE" '.tools[] | select(.name == $r) | {name, description, request_policy}'
```

![What the agent sees: the route and the requests it allows](img/11-route-request-policy/discover.svg)

## Read the checks as the agent

List the check runs for the commit, and keep the id of the one that
failed:

<!-- uat:step check-runs -->
```sh
export CHECKS="http://127.0.0.1:$LOCKSMITH_PORT/api/$CHECKS_ROUTE/repos/$GITHUB_ORG/$GITHUB_REPO"
curl -fsS -H "Authorization: Bearer $TRIAGE_BOT_TOKEN" \
  -H 'Accept: application/vnd.github+json' \
  "$CHECKS/commits/$COMMIT_SHA/check-runs" > "$LOCKSMITH_HOME/check-runs.json"
jq -r '.check_runs[] | [.id, .app.slug, .name, .conclusion] | @tsv' \
  "$LOCKSMITH_HOME/check-runs.json"
export FAILED_RUN="$(jq -r '[.check_runs[] | select(.conclusion == "failure")][0].id' \
  "$LOCKSMITH_HOME/check-runs.json")"
```

![Two check runs, one failed](img/11-route-request-policy/check-runs.svg)

Then read that run's annotations to see why:

<!-- uat:step annotations -->
```sh
curl -fsS -H "Authorization: Bearer $TRIAGE_BOT_TOKEN" \
  -H 'Accept: application/vnd.github+json' \
  "$CHECKS/check-runs/$FAILED_RUN/annotations" \
  | jq -r '.[] | "\(.path):\(.start_line) \(.annotation_level): \(.title): \(.message)"'
```

![The failing check's annotation](img/11-route-request-policy/annotations.svg)

Locksmith presented the sealed token to GitHub; the agent never held it.

## See a write refused

The same token could comment on an issue. Through this route it cannot:
the request matches no allow rule, so Locksmith refuses it before reading
the token, and nothing reaches GitHub:

<!-- uat:step refused -->
```sh
curl -sS -w '\nHTTP %{http_code}\n' -X POST \
  -H "Authorization: Bearer $TRIAGE_BOT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"body":"looks good"}' "$CHECKS/issues/1/comments"
```

![403 request_not_allowed](img/11-route-request-policy/refused.svg)

Each request-policy refusal (403 `request_not_allowed`) is a `request_policy_denied` row in the audit, with the reason
(`not_allowed` here) and never the query, headers or body:

<!-- uat:step audit -->
```sh
locksmith --format json audit query --agent "$TRIAGE_BOT_ID" --tool "$CHECKS_ROUTE" \
  | jq -r '.[] | [.event, .decision, .status, (.details.reason // "-")] | @tsv'
```

The policy also refuses any path that is not already canonical (a
`%`-escape, an empty or `..` segment, a trailing slash) and any request
carrying a method-override header, so an encoded alias cannot slip past
it.

| Status | Code | Meaning |
|---|---|---|
| 403 | `request_not_allowed` | the request matches no allow rule, matches a deny rule, is not canonical or carries a method-override header |
| 403 | `tool_not_allowed` | the agent is not allowed the route, or has no `--broker` selection for it |
| 503 | `request_policy_invalid` | the stored policy no longer validates; every request fails closed until you set or clear it |
| 503 | `credential_unresolved` | the route has no key, or the daemon cannot unseal it |

Next: to fence a broader route instead, allow `* /**` and add deny rules;
the [reference](../reference/cli-reference.md#route-request-policy) explains
how to write deny rules that hold.
