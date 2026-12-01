---
name: locksmith-linear
description: Query and change Linear through a Locksmith route with Linear's GraphQL API. Locksmith holds the Linear API key, so the agent sends only its Locksmith bearer. Use when Locksmith's /tools lists a route with service linear.
license: MIT
metadata:
  version: "3.0.1"
---

# Linear through Locksmith

Your operator gave Locksmith a Linear API key. You call Linear with your own
Locksmith bearer token, and Locksmith adds the key on the way out. You never
see the Linear key, and you never need it.

Linear has one API, GraphQL at `https://api.linear.app/graphql`. Send every
query and mutation as `POST /api/<route>/graphql`, with a JSON body that
holds `query` and `variables`. Each route reaches one Linear workspace.

The examples use `curl` and `jq`, and read these variables:

| Variable | Value |
|---|---|
| `LOCKSMITH_URL` | Locksmith's agent address, such as `http://127.0.0.1:9200` |
| `LOCKSMITH_TOKEN` | your agent bearer token |
| `LINEAR_ROUTE` | the route for your workspace, such as `linear-example` |

## Save a helper

Every call has the same shape, and every answer needs the same checks. This
helper sends one query with its variables and prints the answer's `data`. It
fails on any status other than `200`, and on any answer with `errors`:

<!-- uat:step helper -->
```sh
cat > linear-gql <<'EOF'
#!/bin/sh
# Usage: linear-gql QUERY [VARIABLES-JSON]
set -eu
vars="${2:-}"
[ -n "$vars" ] || vars='{}'
status="$(jq -n --arg query "$1" --argjson variables "$vars" \
    '{query: $query, variables: $variables}' \
  | curl -sS -o linear-answer.json -w '%{http_code}' -X POST \
      -H "Authorization: Bearer $LOCKSMITH_TOKEN" \
      -H 'Content-Type: application/json' --data-binary @- \
      "$LOCKSMITH_URL/api/$LINEAR_ROUTE/graphql")"
if [ "$status" != 200 ] || jq -e '.errors' linear-answer.json > /dev/null 2>&1; then
  echo "Linear call failed: HTTP $status" >&2
  jq -r 'if .errors then .errors[] | "linear \(.extensions.code // "error"): \(.message)"
    elif .error then "locksmith \(.error.code): \(.error.message)" else . end' \
    linear-answer.json >&2 || cat linear-answer.json >&2
  exit 1
fi
jq '.data' linear-answer.json
EOF
chmod +x linear-gql
```

Send your Locksmith bearer in `Authorization`, as the helper does. Never put
a Linear key in a request.

## Find your Linear route

`/tools` lists the routes you may use. A Linear route carries
`"service": "linear"`. You may have one route for each workspace, so check
which workspace each route reaches:

<!-- uat:step find-route -->
```sh
for route in $(curl -fsS -H "Authorization: Bearer $LOCKSMITH_TOKEN" "$LOCKSMITH_URL/tools" \
    | jq -r '.tools[] | select(.service == "linear") | .name'); do
  LINEAR_ROUTE="$route" ./linear-gql '{ viewer { name organization { urlKey } } }' \
    | jq -r --arg route "$route" '[$route, .viewer.organization.urlKey, .viewer.name] | @tsv'
done
```

The `urlKey` is the workspace part of Linear's URLs, as in
`https://linear.app/example-workspace`. Set `LINEAR_ROUTE` to the route whose
`urlKey` matches the workspace your task names. `viewer.name` is the person
or app that your calls act as.

## Read an issue

Pass values in `variables`, never inside the query text. `issue(id:)` takes
an identifier such as `EX-1`, or the issue's `id`:

<!-- uat:step issue -->
```sh
./linear-gql 'query($id: String!) { issue(id: $id) { id identifier title state { name } } }' \
  '{"id": "EX-1"}' > issue.json
jq -r '.issue | "\(.identifier) \(.state.name): \(.title)"' issue.json
export LINEAR_ISSUE_ID="$(jq -r '.issue.id' issue.json)"
```

Mutations take the `id`, not the identifier. The last line keeps it for the
next examples.

Lists come in pages. Ask for a page size with `first`, and select
`pageInfo { hasNextPage endCursor }`. Send `endCursor` back as `after` until
`hasNextPage` is false.

## Treat errors as failures

Linear often answers `200` when a query fails. The answer then carries an
`errors` array, and `data` may be null or partial. Treat any `errors` array as
a failure, whatever the status. The helper does this check:

<!-- uat:step errors -->
```sh
./linear-gql 'query($id: String!) { issue(id: $id) { identifier title } }' '{"id": "EX-404"}'
```

This example fails on purpose, because `EX-404` doesn't exist. The helper
prints Linear's message and exits `1`.

| Status | Sent by | Meaning | What to do |
|---|---|---|---|
| `200` with `errors` | Linear | The query ran, but part of it failed, such as a missing issue. | Read the message and fix the input. |
| `400` | Linear | Linear refused the query: a syntax error, an unknown field or a wrong variable type. | Fix the query. Don't send it again unchanged. |
| `401` | Linear | Linear refused the key. | Tell your operator. The key is theirs, not yours. |
| `403` `tool_not_allowed` | Locksmith | You have no grant for the route, or no account selection on it. | Tell your operator what you need. Don't retry. |
| `503` `credential_unresolved` | Locksmith | Locksmith can't read the route's key. | Tell your operator. |

Locksmith's own refusals use its error envelope, with an `error.code`.
Linear's answers use an `errors` array. The helper prints both.

## Write with care

A mutation changes data that your whole team shares. Before your first write
on a route, check that it reaches the workspace your task names:

<!-- uat:step check-workspace -->
```sh
want="example-workspace"   # the workspace your task names
got="$(./linear-gql '{ viewer { organization { urlKey } } }' | jq -r '.viewer.organization.urlKey')"
if [ "$got" != "$want" ]; then
  echo "route $LINEAR_ROUTE reaches $got, not $want" >&2
  exit 1
fi
echo "route $LINEAR_ROUTE reaches $want"
```

Then send the mutation, and read `success` in the answer:

<!-- uat:step comment -->
```sh
export LINEAR_COMMENT="Build 42 passed on main"
./linear-gql 'mutation($input: CommentCreateInput!) {
    commentCreate(input: $input) { success comment { id url } } }' \
  "$(jq -n --arg issueId "$LINEAR_ISSUE_ID" --arg body "$LINEAR_COMMENT" \
      '{input: {issueId: $issueId, body: $body}}')" \
  | jq -r 'if .commentCreate.success then "commented \(.commentCreate.comment.url)" else "not created" end'
```

## Don't repeat a mutation blindly

A mutation can reach Linear even when its answer never reaches you. A timeout
doesn't mean the write failed. Read the result first, and repeat the mutation
only if your change is missing:

<!-- uat:step check-comment -->
```sh
./linear-gql 'query($id: String!) { issue(id: $id) { comments { nodes { body } } } }' \
  "$(jq -n --arg id "$LINEAR_ISSUE_ID" '{id: $id}')" \
  | jq -r --arg body "$LINEAR_COMMENT" \
      'if any(.issue.comments.nodes[]; .body == $body) then "already commented" else "missing" end'
```

## Stay inside the rate limits

Linear limits each API key to a number of requests and a query complexity
for each hour. Agents on one route may share one key. Over the limit, Linear
answers with an error whose `extensions.code` is `RATELIMITED`. Wait before
you call again. The `X-RateLimit-Requests-Reset` header names the reset time,
in milliseconds since the epoch.

Ask for the fields you need, and keep pages small, such as `first: 50`. A
smaller query costs less complexity.

## Linear's hosted MCP server

Linear also runs a hosted MCP server. Your operator can set it up through
Locksmith instead of an API key route. Then `/tools` lists it with
`type: mcp`, and it has no `service` field. Call it with native MCP, as the
generic skill describes. The operator side is in
[Hosted Linear accounts for native MCP](../../docs/operator/hosted-linear.md).

The generic Locksmith skill (`/skill/locksmith`) covers authentication,
discovery and the error envelope.
