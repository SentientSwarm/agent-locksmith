---
name: locksmith-slack
description: Call Slack's Web API and download Slack files through Locksmith routes. Locksmith holds the Slack token and enforces your method policy, so the agent sends only its Locksmith bearer. Use when Locksmith's /tools lists a route with service slack.
license: MIT
metadata:
  version: "3.0.1"
---

# Slack through Locksmith

Your operator gave Locksmith a Slack token. You call Slack with your own
Locksmith bearer token, and Locksmith adds the Slack token on the way out.
You never see the Slack token, and you never need it.

The examples use `curl` and `jq`, and read these variables:

| Variable | Value |
|---|---|
| `LOCKSMITH_URL` | Locksmith's agent address, such as `http://127.0.0.1:9200` |
| `LOCKSMITH_TOKEN` | your agent bearer token |
| `SLACK_ROUTE` | the Web API route, such as `slack-example` |
| `SLACK_FILES_ROUTE` | the files route, such as `slack-files-example` (file downloads only) |

## Find your Slack routes

`/tools` lists the routes you may use. A Slack route carries
`"service": "slack"`. Read its description before you call it:

<!-- uat:step find-route -->
```sh
curl -fsS -H "Authorization: Bearer $LOCKSMITH_TOKEN" "$LOCKSMITH_URL/tools" \
  | jq -r '.tools[] | select(.service == "slack") | [.name, .description] | @tsv'
```

A Web API route reaches `https://slack.com/api`. A files route reaches
`https://files.slack.com` and only downloads files. Set `SLACK_ROUTE` and
`SLACK_FILES_ROUTE` to the names your listing shows.

## Call a Web API method

Slack's Web API is a set of methods, such as `chat.postMessage`. Send each
method as `POST /api/<route>/<method>`. For example,
`https://slack.com/api/auth.test` becomes
`$LOCKSMITH_URL/api/$SLACK_ROUTE/auth.test`. Send your Locksmith bearer in
`Authorization`, and never put a Slack token in the body.

Send arguments as a form body or as JSON. A JSON body needs
`Content-Type: application/json; charset=utf-8`.

## Know who you post as

Every call carries the identity of the Slack token your operator chose. A
user token acts as a person, so posts show that person's name. A bot token
acts as the Slack app, so posts show the app's name. `auth.test` tells you
which one you have:

<!-- uat:step whoami -->
```sh
curl -fsS -X POST -H "Authorization: Bearer $LOCKSMITH_TOKEN" \
  "$LOCKSMITH_URL/api/$SLACK_ROUTE/auth.test" \
  | jq -r '"\(.team) \(.team_id) \(.user) \(if .bot_id then "bot" else "user" end)"'
```

A `bot_id` in the answer means a bot token. You can't change the identity.
Ask your operator for another route if you need to act as someone else.

## Page through lists

Slack splits long lists into pages with a cursor. Each answer names the next
page in `response_metadata.next_cursor`. Send it back as `cursor`, and stop
when it is empty:

<!-- uat:step list-channels -->
```sh
cursor=""
: > channels.tsv
while :; do
  curl -fsS -X POST -H "Authorization: Bearer $LOCKSMITH_TOKEN" \
    --data-urlencode "limit=200" --data-urlencode "cursor=$cursor" \
    "$LOCKSMITH_URL/api/$SLACK_ROUTE/conversations.list" > page.json
  jq -e '.ok' page.json > /dev/null
  jq -r '.channels[] | [.id, .name] | @tsv' page.json | tee -a channels.tsv
  cursor="$(jq -r '.response_metadata.next_cursor // ""' page.json)"
  [ -n "$cursor" ] || break
done
export SLACK_CHANNEL="$(awk -F'\t' '$2 == "general" { print $1 }' channels.tsv)"
```

Methods take a channel id, such as `C0123456789`, not a channel name. The
last line keeps the id of `#general` for the next examples.

## Post a message

Send `chat.postMessage` with a JSON body. Check `ok` in the answer, and keep
`ts`, which identifies the message:

<!-- uat:step post -->
```sh
export SLACK_TEXT="Build 42 passed on main"
jq -n --arg channel "$SLACK_CHANNEL" --arg text "$SLACK_TEXT" \
  '{channel: $channel, text: $text}' \
  | curl -fsS -X POST -H "Authorization: Bearer $LOCKSMITH_TOKEN" \
      -H 'Content-Type: application/json; charset=utf-8' --data-binary @- \
      "$LOCKSMITH_URL/api/$SLACK_ROUTE/chat.postMessage" \
  | jq -r 'if .ok then "posted \(.ts)" else "error \(.error)" end'
```

## Don't resend a write blindly

A write can reach Slack even when its answer never reaches you. A timeout
or a dropped network link after `chat.postMessage` doesn't mean the post
failed. Read the channel's history first, and resend only if your message
is missing:

<!-- uat:step check-post -->
```sh
for attempt in 1 2 3; do
  status="$(curl -sS -o history.json -D headers.txt -w '%{http_code}' -X POST \
    -H "Authorization: Bearer $LOCKSMITH_TOKEN" \
    --data-urlencode "channel=$SLACK_CHANNEL" --data-urlencode "limit=20" \
    "$LOCKSMITH_URL/api/$SLACK_ROUTE/conversations.history")"
  [ "$status" = 429 ] || break
  delay="$(tr -d '\r' < headers.txt | sed -n 's/^[Rr]etry-[Aa]fter: *//p')"
  sleep "${delay:-1}"
done
jq -r --arg text "$SLACK_TEXT" \
  'if any(.messages[]; .text == $text) then "already posted" else "missing" end' \
  history.json
```

The loop also shows how to handle rate limits. Slack answers `429` when you
call a method too often. Wait the seconds that `Retry-After` names, then try
again. Every agent on the route shares one token and one rate limit.

## Download a file

A message's files carry a `url_private` on `https://files.slack.com`. Don't
fetch it directly, because it needs the Slack token. Replace
`https://files.slack.com` with your files route, and send your Locksmith
bearer:

<!-- uat:step download -->
```sh
url="$(jq -r '[.messages[].files[]?.url_private][0]' history.json)"
case "$url" in
  https://files.slack.com/*) ;;
  *) echo "not a Slack file URL: $url" >&2; exit 1 ;;
esac
curl -fsS -H "Authorization: Bearer $LOCKSMITH_TOKEN" -o report.txt \
  "$LOCKSMITH_URL/api/$SLACK_FILES_ROUTE${url#https://files.slack.com}"
cat report.txt
```

The `case` line refuses any other host. Never send your Locksmith bearer to
a URL outside `$LOCKSMITH_URL`.

## Read Slack's errors

Slack answers most errors with HTTP `200` and `"ok": false`. The `error`
field names the problem, so always check `ok`:

<!-- uat:step not-ok -->
```sh
curl -fsS -X POST -H "Authorization: Bearer $LOCKSMITH_TOKEN" \
  --data-urlencode "channel=C0000000000" \
  "$LOCKSMITH_URL/api/$SLACK_ROUTE/conversations.history" \
  | jq -r 'if .ok then "ok" else "slack error: \(.error)" end'
```

| `error` | Meaning |
|---|---|
| `channel_not_found` | The id is wrong, or the token can't see that channel. |
| `not_in_channel` | The token's user or bot isn't a member of the channel. |
| `missing_scope` | The token lacks a scope. Ask your operator. |
| `invalid_auth` | Slack refused the token. Ask your operator to check it. |
| `ratelimited` | Too many calls. Wait for `Retry-After`. |

## When Locksmith refuses a call

Your operator may limit which methods you can call. That limit is your method
policy. Locksmith refuses any other method with `403` before the call reaches
Slack. The body is Locksmith's error envelope, with an `error.code`:

| Code | Meaning |
|---|---|
| `method_not_allowed` | Your method policy refuses this method. |
| `request_not_allowed` | The route's request policy refuses this method and path. |
| `tool_not_allowed` | You have no grant for the route, or no account selection on it. |

These refusals are deliberate. Don't retry them, and don't look for another
method to do the same thing. Tell your operator what you need and why:

<!-- uat:step refused -->
```sh
curl -sS -w '\nHTTP %{http_code}\n' -X POST \
  -H "Authorization: Bearer $LOCKSMITH_TOKEN" \
  "$LOCKSMITH_URL/api/$SLACK_ROUTE/chat.delete"
```

Send the method name exactly, with no `%`-escapes, slashes or trailing
segments. The method policy refuses anything else.

The generic Locksmith skill (`/skill/locksmith`) covers authentication,
discovery and the error envelope.
