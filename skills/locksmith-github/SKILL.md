---
name: locksmith-github
description: Call GitHub's REST and GraphQL APIs and use git over HTTPS through a Locksmith route. Locksmith holds the GitHub token and enforces the route's request policy, so the agent sends only its Locksmith bearer. Use when Locksmith's /tools lists a route with service github.
license: MIT
metadata:
  version: "3.0.2"
---

# GitHub through Locksmith

Your operator gave Locksmith a GitHub token. You call GitHub with your own
Locksmith bearer token, and Locksmith adds the GitHub credential on the way
out. You never see the GitHub token, and you never need it.

The examples use `curl`, `jq` and `git`, and read these variables:

| Variable | Value |
|---|---|
| `LOCKSMITH_URL` | Locksmith's agent address, such as `http://127.0.0.1:9200` |
| `LOCKSMITH_TOKEN` | your agent bearer token |
| `GITHUB_ROUTE` | the GitHub API route, such as `github-api-example-org` |
| `GIT_ROUTE` | the git route, such as `github-git-example-org` (git only) |

## Find your GitHub routes

`/tools` lists the routes you may use. A GitHub route carries
`"service": "github"`. Its description and `request_policy` say what it
allows, so read both before you call it:

<!-- uat:step find-route -->
```sh
curl -fsS -H "Authorization: Bearer $LOCKSMITH_TOKEN" "$LOCKSMITH_URL/tools" \
  | jq -r '.tools[] | select(.service == "github") | [.name, .description] | @tsv'
```

Operators usually create routes per organization. A `github-api-<org>` route
reaches the REST and GraphQL APIs. A `github-git-<org>` route carries git
traffic. A `github-checks-<org>` route only reads check runs. Set
`GITHUB_ROUTE` and `GIT_ROUTE` to the names your listing shows.

## Call the REST API

Put any GitHub REST path after `/api/<route>`. For example,
`https://api.github.com/repos/example-org/demo` becomes
`$LOCKSMITH_URL/api/$GITHUB_ROUTE/repos/example-org/demo`. Send your Locksmith
bearer in `Authorization`, and keep GitHub's other headers, such as
`Accept: application/vnd.github+json`. Locksmith removes your bearer and adds
the GitHub credential.

Set the repository and commit the next examples use:

<!-- uat:step repo -->
```sh
export GITHUB_REPO="example-org/demo"
export COMMIT_SHA="3f1c9e0d5b7a2c4e6f8091a3b5c7d9e1f2a4b6c8"
```

## Read check runs and suites

GitHub's checks API says which checks ran on a commit and why one failed.
These six reads cover it:

| Read | Path |
|---|---|
| Check runs for a commit | `GET /repos/{owner}/{repo}/commits/{ref}/check-runs` |
| Check suites for a commit | `GET /repos/{owner}/{repo}/commits/{ref}/check-suites` |
| One check run | `GET /repos/{owner}/{repo}/check-runs/{id}` |
| A check run's annotations | `GET /repos/{owner}/{repo}/check-runs/{id}/annotations` |
| One check suite | `GET /repos/{owner}/{repo}/check-suites/{id}` |
| A check suite's runs | `GET /repos/{owner}/{repo}/check-suites/{id}/check-runs` |

List the commit's check runs, then read the annotations of the first failed
run:

<!-- uat:step check-runs -->
```sh
api="$LOCKSMITH_URL/api/$GITHUB_ROUTE/repos/$GITHUB_REPO"
curl -fsS -H "Authorization: Bearer $LOCKSMITH_TOKEN" \
  -H 'Accept: application/vnd.github+json' \
  "$api/commits/$COMMIT_SHA/check-runs" > check-runs.json
jq -r '.check_runs[] | [.id, .app.slug, .name, .conclusion] | @tsv' check-runs.json
failed="$(jq -r '[.check_runs[] | select(.conclusion == "failure")][0].id' check-runs.json)"
curl -fsS -H "Authorization: Bearer $LOCKSMITH_TOKEN" \
  -H 'Accept: application/vnd.github+json' "$api/check-runs/$failed/annotations" \
  | jq -r '.[] | "\(.path):\(.start_line) \(.title): \(.message)"'
```

Use the full commit SHA. A `github-checks-<org>` route allows only these six
reads, with `GET` and `HEAD`.

## Follow pagination

GitHub splits long lists into pages. Ask for a page size with `per_page`, up
to 100. The `Link` response header names the next page as `rel="next"`.
Locksmith rewrites GitHub's URLs in `Link` to your route, so follow them as
they are. Stop when no `rel="next"` link is left:

<!-- uat:step paginate -->
```sh
url="$LOCKSMITH_URL/api/$GITHUB_ROUTE/repos/$GITHUB_REPO/commits/$COMMIT_SHA/check-runs?per_page=1"
headers="$(mktemp)"
while [ -n "$url" ]; do
  curl -fsS -D "$headers" -H "Authorization: Bearer $LOCKSMITH_TOKEN" \
    -H 'Accept: application/vnd.github+json' "$url" \
    | jq -r '.check_runs[] | [.id, .name, .conclusion] | @tsv'
  url="$(tr -d '\r' < "$headers" \
    | sed -n '/^[Ll][Ii][Nn][Kk]:/s/.*<\([^>]*\)>; *rel="next".*/\1/p')"
  case "$url" in "$LOCKSMITH_URL"/*) ;; *) url="" ;; esac
done
rm -f "$headers"
```

The `case` line drops any link outside `$LOCKSMITH_URL`. Such a link would
bypass Locksmith, and it would fail without the GitHub credential anyway.

## When Locksmith refuses a request

A route's request policy names the methods and paths it allows. Locksmith
refuses anything else with `403` before the request reaches GitHub. Its
body is Locksmith's error envelope, with an `error.code`:

| Code | Meaning |
|---|---|
| `request_not_allowed` | The route's request policy refuses this method and path. |
| `method_not_allowed` | Your account binding's method policy refuses this call. |
| `tool_not_allowed` | You have no grant for the route, or no account selection on it. |

These refusals are deliberate. Don't retry them, and don't look for another
path to the same operation. Tell your operator what you need and why. For
example, many routes refuse branch deletion:

<!-- uat:step refused -->
```sh
curl -sS -w '\nHTTP %{http_code}\n' -X DELETE \
  -H "Authorization: Bearer $LOCKSMITH_TOKEN" \
  "$LOCKSMITH_URL/api/$GITHUB_ROUTE/repos/$GITHUB_REPO/git/refs/heads/old-feature"
```

A policy also refuses a path that isn't canonical. Send paths without
`%`-escapes, empty or `..` segments and trailing slashes. Never send a
method-override header such as `X-HTTP-Method-Override`.

## Tell GitHub's errors from Locksmith's

GitHub answers `404 Not Found` for a private repository the token can't see.
It doesn't answer `403`, so a missing repository and a hidden one look the
same:

<!-- uat:step not-found -->
```sh
curl -sS -w '\nHTTP %{http_code}\n' -H "Authorization: Bearer $LOCKSMITH_TOKEN" \
  -H 'Accept: application/vnd.github+json' \
  "$LOCKSMITH_URL/api/$GITHUB_ROUTE/repos/example-org/private-repo"
```

GitHub's error body has a `message` field and no `error.code`. After a
`404`, check the owner and repository name first. If they are right, ask
your operator whether the route's token covers that repository.

A GitHub `403` with a `message` means the token lacks a permission. It can
also mean a rate limit, when `x-ratelimit-remaining` is `0`. Every agent on
the route shares one token, so wait until `x-ratelimit-reset` before you try
again.

## Use GraphQL

GraphQL is `POST /graphql` on the API route:

<!-- uat:step graphql -->
```sh
curl -fsS -X POST -H "Authorization: Bearer $LOCKSMITH_TOKEN" \
  -H 'Content-Type: application/json' -d '{"query":"query { viewer { login } }"}' \
  "$LOCKSMITH_URL/api/$GITHUB_ROUTE/graphql" | jq -r '.data.viewer.login'
```

One GraphQL request can carry any mutation, so a request policy can't fence
it by path. Many routes therefore refuse `POST /graphql` with
`403 request_not_allowed`. Use the REST API on those routes. Tools built on
GraphQL, such as `gh pr create`, need a route that allows it.

## Use git over HTTPS

Git goes through the git route, whose upstream is `https://github.com`. Give
git two settings. The first rewrites the organization's GitHub URLs to the
route. The second sends your Locksmith bearer to the route only:

<!-- uat:step git -->
```sh
org="${GITHUB_REPO%%/*}"
git config --global url."$LOCKSMITH_URL/api/$GIT_ROUTE/$org/".insteadOf "https://github.com/$org/"
export GIT_CONFIG_COUNT=1
export GIT_CONFIG_KEY_0="http.$LOCKSMITH_URL/api/$GIT_ROUTE/.extraHeader"
export GIT_CONFIG_VALUE_0="Authorization: Bearer $LOCKSMITH_TOKEN"
git clone -q "https://github.com/$GITHUB_REPO.git" demo
git -C demo log --oneline -1
```

The bearer stays in the environment, out of files and process arguments.
Run fetch and push from the same environment. A push works only when the
route allows it, and Locksmith refuses other calls as shown above.

The generic Locksmith skill (`/skill/locksmith`) covers authentication,
discovery and the error envelope.
