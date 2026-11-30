---
title: "Credentials agents can read: the rules travel, the token stays home"
status: draft
feature: agent-414-onboarding-and-consumption
linear: AGENT-414
architecture: agent-locksmith:docs/concepts/architecture.md
publish: undecided
---

# Credentials agents can read: the rules travel, the token stays home

An agent waiting on a pull request wanted one fact: which check failed. It asked
GitHub through Locksmith for the commit's check runs. GitHub answered `403` with
`X-Accepted-Github-Permissions: checks=read`. Every GitHub route held a
fine-grained token, and fine-grained tokens have no Checks permission at all.

The token that can read check runs is a classic token with the `repo` scope. It
can also write to every repository its user reaches. So the choice looked like
this: an agent that can't see why its build failed, or an agent holding a key
to everything.

I think that choice is false, and the way out is the theme of this post. Keep
the broad token inside a proxy the agent can't see into. Fence it with rules the
proxy enforces. Then tell the agent those rules, and how to use the service
behind them, from the same place. The agent never reads the credential. It can
read everything about what the credential lets it do.

## Two gaps, one of custody and one of knowledge

Locksmith is a credential proxy for AI agents. An operator registers a route,
such as `github-api-example-org`, and seals a token on it. An agent calls
`/api/<route>/...` with its own bearer token. Locksmith checks the agent's grant,
strips the agent's `Authorization` and API-key headers, and injects the sealed
credential.

That design already kept tokens away from agents. It didn't solve two other
problems. The first is bounds: a provider token is scoped the way the provider
chose. GitHub's fine-grained tokens were too narrow for check runs, and classic
tokens were far too wide.

The second is knowledge. The setup steps for GitHub, Slack and Linear routes
lived in private setup scripts. How an agent should call each service lived in
private agent skills. Those hard-coded one deployment's addresses and route
names. Someone installing Locksmith from the public repository had neither the
scripts nor the skills.

## Bounds belong to the proxy, not the provider

The first stance: when a provider's scopes don't fit, Locksmith bounds the token
itself. A route can carry a request policy, a list of `allow` and `deny` rules
over method and path. A request passes only when an allow rule matches and no
deny rule does. Deny wins, as it does for the method policies Locksmith already
had.

The policy refuses anything it can't read plainly. A path with a `%` escape, an
empty, `.` or `..` segment, or a trailing slash is refused. So is any
method-override header. I'd rather refuse a legitimate oddity than guess how
GitHub decodes `hook%73`. [ADR-0006](../adr/0006-route-request-policy.md)
records those choices and the costs they carry.

That gives two GitHub shapes. A checks-only route allows six reads, the check
run and check suite endpoints, for one organization. A classic token behind it
reads exactly that and nothing else. The main route goes the other way: it
allows everything, then denies the settings an agent shouldn't touch.

## A deny list is code, so test it like code

The obvious objection to a deny list is that it's a blocklist, and blocklists
miss things. It's a fair objection, and our own review proved it twice. One
finding was a method-override header spelled with underscores. The other was
GitHub's numeric alias, `/repositories/<id>`, which reaches a repository without
its `/repos/<owner>/<repo>` path.

So the recommended list ships with its tests. It has 20 deny rules. The UAT
sends one request aimed at each rule to a local GitHub stub. Every one comes
back `403 request_not_allowed`, and the stub records zero requests. The
[GitHub page](../services/github.md) also says what the list doesn't cover,
such as Pages and topics.

GraphQL is the case a path can't fence. One `POST /graphql` can carry any
mutation, so the list denies `/graphql` outright. The cost is real: `gh pr
create` and other GraphQL tools fail on that route. The page says so, and points
agents that need GraphQL at a fine-grained route instead.

## Guidance comes from the same place as enforcement

The second stance: an agent should learn a route's rules from the proxy that
enforces them. A skill in someone else's repository goes stale the moment an
operator changes a policy. The proxy's copy can't.

Locksmith 3.0.0, the next release, keeps its agent guidance in a top-level
`skills/` directory in the Agent Skills format. There is a generic `locksmith`
skill and four service skills: `locksmith-github`, `locksmith-slack`,
`locksmith-linear` and `locksmith-codex`. The daemon embeds them at build time.
`GET /skill/locksmith-github` returns the repository file byte for byte.

The personalized `/skill` does the rest. For an authenticated agent it lists
each route the agent may call, renders that route's request policy, and inlines
the service skill once per service. An agent with a GitHub route gets the
GitHub skill, and the rules on its route, in one fetch.

To pick the skill, Locksmith has to know which service a route fronts. An
explicit `metadata.service` wins. Otherwise Locksmith infers it from the
upstream host, so `api.github.com` means GitHub. That mirrors how Locksmith
already chose its Codex behaviour. [ADR-0007](../adr/0007-agent-guidance-and-service-skills.md)
explains the rule and the alternatives it beat.

## A bug that one rule fixed

Before this change, Codex guidance was a special case keyed on the route name
`codex`. The renderer also listed only routes of kind `tool`. The seeded `codex`
route is a model route. An agent granted only that route got a personalized `/skill` that
began _No tools currently available to you._ and said nothing about Codex.

Nobody had reported it, because the guidance looked present in the source. It
took reading the renderer beside the seed catalog to see the two never met. The
service resolver fixed it as a side effect. Codex became one service skill among
four, model routes joined the personalized `/skill`, and the special case went
away.

## Docs that run as written

Guidance only helps if it's right, and setup pages rot quietly. Each service now
has an operator page under [docs/services](../services/README.md). It covers
credential modes and their tradeoffs, numbered setup steps, a permission table,
gotchas and a checklist. A [three-step quickstart](../guide/00-quickstart.md)
goes from install to an agent's first call.

Every marked block on those pages runs under the UAT harness. It runs against
local GitHub, Slack and Linear stubs, so no test touches a real provider. The
same holds for the runnable service skills. The UAT suite grew from 59 passing
cases to 88. A docs lint fails on broken links, private addresses and the house
style rules.

Running the pages caught what reading missed. The quickstart's first three
reviews each found one gap in its two-terminal flow. All three were about the
second terminal: its operator token, its `PATH`, and a `PATH` that assumed the
build directory. A one-shell test can't see those. The page now sets them with
commands the UAT runs, so they can't come back unnoticed.

## What an operator and an agent get

An operator outside the project can install Locksmith and follow one page per
service. They can give an agent a broad token whose reach Locksmith bounds, and
they can see that bound tested. They don't need anyone's private scripts.

An agent, or the person writing one, needs a token and a URL. `GET /skill` says
which routes exist, what each one allows, and how to call the service behind
it. `/tools` names each route's `service` and `skill`. The
[agent quickstart](../agents/quickstart.md) walks that path.

The agent from the opening now reads which check failed. It does that through a
route whose token it will never see. Ask it why it may read check runs but not
push, and it can quote the rule.

## Where to go next

- [Architecture: agent guidance and service skills](../concepts/architecture.md#agent-guidance-and-service-skills-agent-414)
  shows how the skill files, the resolver and the discovery routes fit together.
- [Architecture: route request policy](../concepts/architecture.md#route-request-policy-agent-412)
  shows where the policy check sits in the request flow.
- [ADR-0006](../adr/0006-route-request-policy.md) records the request policy,
  canonical paths and the GraphQL limit.
- [ADR-0007](../adr/0007-agent-guidance-and-service-skills.md) records
  `skills/` as the single source and the service rule.
- [Services](../services/README.md) has the GitHub, Slack and Linear pages,
  with the recommended GitHub deny list.
- [Journey 11](../guide/11-route-request-policy.md) builds the checks-only route
  step by step.
- [The GitHub skill](../../skills/locksmith-github/SKILL.md) is what an agent
  reads.

<!--
Sources for the figures and claims in this draft (feature folder unless noted):
- The 403 with X-Accepted-Github-Permissions: checks=read. Source: AGENT-412 spec "Why now".
  It was measured on staging on 2026-11-29.
- Fine-grained tokens lack Checks; a classic repo token reads check runs. Source: AGENT-412 spec.
- Six reads on the checks-only route: AGENT-412 spec C16; docs/services/github.md "Checks-only route".
- Two review findings (underscore override headers; /repositories/<id> alias): AGENT-412 retro,
  "Whether it was right" and "Smaller".
- 20 deny rules, each refused 403 request_not_allowed with 0 stub records:
  evidence/D-002/verification.md (CP3).
- GraphQL denied, gh pr create fails: spec C15; docs/services/github.md "GraphQL".
- Five skills (generic plus four service skills), byte-identical /skill/<name>, inlining:
  spec C3, C4; ADR-0007.
- Seeded codex agent read "No tools currently available to you.": evidence/F-004/verification.md
  and base-57e563b-seeded-codex-personal.md; spec "Prior work" (/skill origins).
- UAT 59 PASS at the base: spec "Baseline"; 88 PASS: evidence/D-009/uat-full-release.txt.
- Quickstart doc check runs 1-3 each found one two-terminal gap: progress.md, D-005 session entry.
  The gaps were the token, the PATH, and a source-build PATH relative to $PWD.
- Three-step quickstart (Step 1/3 to 3/3): spec Intent item 3; evidence/D-005/verification.md.
- Locksmith 3.0.0: Cargo.toml version and spec "Release". The v3.0.0 tag is not cut yet.
-->
