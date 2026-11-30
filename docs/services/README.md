# Services

Locksmith has built-in support for three tool services. For each one it
ships an operator page and a service skill for agents. Codex, a model
service, has a service skill too. Locksmith names the skill in
each HTTP route's `/tools` entry and inlines it into the agent's `/skill`.
Hosted MCP routes get no service skill.

| Service | Credential options | Route kind and protocol | Request policy | Method policy | Service skill | Setup page |
|---|---|---|---|---|---|---|
| GitHub | fine-grained token per organization; classic `repo` token behind a deny list; checks-only classic token; git Basic credential | `tool`, `http` (`github-api-<org>`, `github-git-<org>`) | yes: the recommended deny list, or the checks-only allow list | no | [`locksmith-github`](../../skills/locksmith-github/SKILL.md) | [GitHub](github.md) |
| Slack | sealed user or bot token on a broker route; sealed token per agent; OAuth to Slack's hosted MCP | `tool`, `http` (Web API and files); hosted MCP as `mcp_streamable_http` | yes | yes: Slack Web API methods | [`locksmith-slack`](../../skills/locksmith-slack/SKILL.md) | [Slack OAuth](../operator/slack-oauth.md) |
| Linear | API key per workspace, as a route key or per agent; OAuth to Linear's hosted MCP | `tool`, `http` (`POST /graphql`); hosted MCP as `mcp_streamable_http` | yes, but every query and mutation is `POST /graphql` | no | [`locksmith-linear`](../../skills/locksmith-linear/SKILL.md) | [Hosted Linear](../operator/hosted-linear.md) |

Locksmith picks a route's service from `--metadata service=<name>`. Without
it, Locksmith infers these three services from four upstream hosts:
`api.github.com`, `slack.com`, `files.slack.com` and `api.linear.app`. Set it
explicitly for any other host, such as GitHub Enterprise Server.

For any other service, start from these journeys:
[an HTTP service](../guide/02-http-service.md),
[an MCP service](../guide/05-mcp-service.md) and
[an OAuth service](../guide/06-oauth-service.md).
