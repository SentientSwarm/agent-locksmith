# Glossary

This page fixes one term per concept. Use the term in the first column. The
docs lint (`qa/tests/test_docs_lint.py`) flags each word in the Avoid column on
the pages it styles.

A word in backticks is never flagged. Quote an API field, a CLI flag or a
`/skill` heading in backticks when it uses an avoided word, such as
`registration` or `Tool connections`.

| Term | Meaning | Avoid |
|---|---|---|
| route | A named upstream that Locksmith fronts at `/api/<name>`, with its auth, egress and limits. Its kind is `tool`, `model` or `infra`. | connection, registration, tool route |
| broker route | A route to a destination that holds the provider accounts itself. Locksmith sends one route-level key and names the calling agent. | pool route |
| upstream | The URL a route forwards requests to. | backend URL, target URL |
| service | The provider a route reaches: `github`, `slack`, `linear` or `codex`. Set it with `metadata.service`, or Locksmith infers it from the upstream host. | provider type |
| agent | A program that calls routes through Locksmith with its own bearer token or client certificate. | client app |
| operator | The person who installs Locksmith and manages routes, agents, grants and credentials. | administrator, admin user |
| grant | An operator's permission for one agent to use one route. An agent without a grant gets `403 tool_not_allowed`. | ACL entry, allowlist entry |
| account binding | An agent's selected account on a route: which credential Locksmith injects for that agent. | credential override, per-agent override |
| request policy | A route's `allow` and `deny` rules over method and path. A request passes only if an allow rule matches and no deny rule does. | path policy, route policy |
| method policy | An account binding's optional allow and deny list of upstream methods, such as Slack Web API methods. | binding policy |
| sealed credential | A credential Locksmith stores encrypted at rest under its sealing key. Reads never return the value. | stored secret, encrypted secret |
| sealing key | The key that seals credentials at rest, from `LOCKSMITH_CREDENTIAL_SEALING_KEY`. | master key |
| skill | Agent guidance in the Agent Skills format, served at `GET /skill` and `GET /skill/<name>`. | prompt file |
| service skill | The skill for one service, such as `locksmith-github`. The personalized `/skill` includes it for each service an agent can reach. | provider skill |
