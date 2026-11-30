# Agent developer quickstart

Your agent needs two values from the operator: the Locksmith URL and its
own Locksmith token. Locksmith holds the service credentials and adds them
to each call. Your agent never sees them.

1. Fetch `$LOCKSMITH_URL/skill` with `Authorization: Bearer <token>`.
2. Give the returned Markdown to your agent as its instructions.
3. Call each route at `$LOCKSMITH_URL/api/<route>/<path>` with the same token.

The personalized `/skill` lists the agent's routes and includes the guide of
each service the agent can reach. The operator's side of this path is the
[quickstart](../guide/00-quickstart.md).

For the details, see [HTTP services](http-services.md), the
[`/skill` reference](../reference/skill-reference.md) and the
[wire contract](../reference/wire-contract.md).
