---
title: "Credentials agents can read: the rules travel, the token stays home"
status: draft
feature: agent-414-onboarding-and-consumption
linear: AGENT-414
architecture: agent-locksmith:docs/architecture.md
publish: agent-locksmith repository (docs/blog/ on main)
---

# Credentials agents can read: the rules travel, the token stays home

Agents that wait on a merge need to see which check failed. On a staging
deployment, a request through Locksmith for a commit's check runs came back
`403` from GitHub, with `X-Accepted-Github-Permissions: checks=read`. Every
GitHub route held a fine-grained token, and fine-grained tokens have no Checks
permission at all.

A classic token with the `repo` scope can read check runs. It can also act on
every repository its user reaches, with that user's rights. So the choice looked
like this: an agent that can't see why its build failed, or an agent holding a
key to everything.

I think that choice is false, and the way out is the theme of this post. Keep
the broad token inside a proxy the agent can't see into. Fence it with rules the
proxy enforces. Then tell the agent those rules, and how to use the service
behind them, from the same place. The proxy never gives the agent the
credential, though an upstream that echoes request headers could. The agent can
read the request policy that fences it.

## Two gaps, one of bounds and one of knowledge

Locksmith is a credential proxy for AI agents. An operator registers a route,
such as `github-api-example-org`, and seals a token on it. An agent calls
`/api/<route>/...` with its own bearer token or client certificate. Locksmith
checks the agent's grant, strips the agent's `Authorization` and API-key
headers, and injects the sealed credential.

That design already kept tokens away from agents. It didn't solve two other
problems. The first is bounds: a provider token is scoped the way the provider
chose. A binding's method policy could narrow Slack-style methods, but not REST
paths with ids in them. GitHub's fine-grained tokens were too narrow for check
runs, and classic tokens were far too wide.

The second is knowledge. Much of how to set up GitHub, Slack and Linear routes
lived in private scripts. How an agent should call Slack and Linear lived
in private agent skills. Those hard-coded one deployment's address and route
names. Someone installing Locksmith from the public repository had neither the
scripts nor the skills.

## Bounds belong to the proxy, not the provider

The first stance: when a provider's scopes don't fit, Locksmith bounds the token
itself. A route can carry a request policy, a list of `allow` and `deny` rules
over method and path. A request passes only when an allow rule matches and no
deny rule does. Deny wins, as it does for the method policies Locksmith already
had.

The policy refuses a path rather than normalize it. A path with a `%` escape, an
empty, `.` or `..` segment, or a trailing slash is refused. So is a request
with one of the three method-override headers Locksmith knows. I'd rather refuse
a legitimate oddity than guess how GitHub decodes `hook%73`.
[ADR-0006](../adr/0006-route-request-policy.md) records those choices and the
costs they carry.

That gives two GitHub shapes. A checks-only route allows six reads, the check
run and check suite endpoints, for one organization. An agent can use the
classic token behind it only for requests that match those reads. The main route
goes the other way: one broad allow rule, then a deny list, mostly of
destructive and administrative calls.

## A deny list is code, so test it like code

The obvious objection to a deny list is that it's a blocklist, and blocklists
miss things. It's a fair objection, and our own reviews proved it. The code
review found a method-override header spelled with underscores. It also found
GitHub's numeric alias, `/repositories/<id>`, which reaches a repository without
its `/repos/<owner>/<repo>` path. Doc checks of the GitHub page then found more
gaps, such as `/organizations/<id>`. Five of them became deny rules.

So the recommended list ships with its tests. It has 20 deny rules. The UAT
sends one request aimed at each rule through a route whose upstream is a local
GitHub stub. Every one comes back `403 request_not_allowed`, and the stub
records zero requests. The
[GitHub page](../services/github.md) also says what the list doesn't cover,
such as Pages and topics.

A path can't fence GraphQL. One `POST /graphql` can carry any mutation, so the
list denies `/graphql` outright. The cost is real: `gh pr create` and other
GraphQL tools fail on that route. The page says so, and tells the operator to
give an agent that needs GraphQL a fine-grained route instead.

## Guidance comes from the same place as enforcement

The second stance: an agent should learn a route's rules from the proxy that
enforces them. A skill in someone else's repository goes stale the moment an
operator changes a policy. The policy the proxy renders comes from the one it
enforces, so it can't drift.

Locksmith 3.0.0 shipped its skills in a top-level `skills/` directory, in the
Agent Skills format. There is a generic `locksmith`
skill and four service skills: `locksmith-github`, `locksmith-slack`,
`locksmith-linear` and `locksmith-codex`. The daemon embeds them at build time.
`GET /skill/locksmith-github` returns the repository file byte for byte.

The personalized `/skill` does the rest. For an agent that sends its bearer
token, it lists the agent's eligible routes. It renders the request policy of
each listed route that has one, and inlines the service skill once per service.
An agent with an eligible checks-only route on `api.github.com` gets, in one
fetch, the GitHub skill and the six reads the route allows.

To pick the skill, Locksmith has to know which service a route fronts. For an
HTTP route, an explicit `metadata.service` wins. Otherwise the upstream host
decides, so
`api.github.com` means GitHub. Failing that, a route with the Codex profile is
Codex, the profile that already selects Locksmith's Codex behaviour. A GitHub
Enterprise Server route, or a git route on `github.com`, needs the explicit
field. [ADR-0007](../adr/0007-agent-guidance-and-service-skills.md) explains the
rule and the alternatives it beat.

## A bug that reading the code found

Before this change, Codex guidance was a special case keyed on the route name
`codex`. The renderer also listed only routes of kind `tool`. The seeded `codex`
route is a model route. An agent granted only that route got a personalized
`/skill` whose tool list read _No tools currently available to you._ It gave no
Codex guidance.

Reading the renderer beside the seed catalog showed that the two never met. Two
changes fixed it. The renderer now picks the Codex guide by the route's service,
not its name. It also reads model routes. Codex became one service skill among
four, and the special case went away.

## Docs that run as written

Guidance only helps if it's right, and setup pages rot quietly. GitHub, Slack and
Linear each now have an operator page under
[docs/services](../services/README.md). Each covers credential modes and their
tradeoffs, numbered setup steps, a permission table, gotchas and a checklist. A
[three-step quickstart](../guide/00-quickstart.md) goes from install to an
agent's first call.

Every marked block on those pages runs under the UAT harness. It runs against
local GitHub, Slack and Linear stubs, so the UAT touches no real provider. The
same holds for the runnable service skills. The UAT suite grew from 59 passing
cases to 88. A docs lint checks the relative links on those pages and looks for
private addresses. On the service pages it also fails over-long sentences and
steps, and words the glossary says to avoid.

Reading caught what running missed. The quickstart's first three reviews each
found one blocking gap in its two-terminal flow, and the UAT passed the page
every time.
All three were about the second terminal: its operator token, its `PATH`, and a
`PATH` that assumed the build directory. A one-shell test can't see those. The
page now sets them with commands the UAT runs.

## What an operator and an agent get

An operator outside the project can install Locksmith and follow one page each
for GitHub, Slack and Linear. For GitHub, they can grant an agent a route whose
broad token Locksmith bounds, and they can see that bound tested. They don't
need anyone's private scripts.

An agent, or the person writing one, starts with a token and a URL, plus a
client certificate where the listener requires one. Sent with that token,
`GET /skill` lists the agent's eligible routes and what a route's request policy
allows. It adds the guide for each service Locksmith knows those routes
front. In `/tools` and `/models`, each route whose service Locksmith knows names
the service and its skill. The [agent quickstart](../agents/quickstart.md) walks
that path.

On staging, the call from the opening worked through a checks-only route. A
request with an agent's token returned a private repository's check runs,
including checks that don't run in GitHub Actions. The same call on a
fine-grained route still got `403`. A `POST` through the checks-only route got
`403 request_not_allowed`, and nothing reached GitHub. The agent never held the
classic token. An agent granted that route can read the route's request policy,
in `/tools` or in a `/skill` fetched with its bearer token.

## Where to go next

- [Architecture: discovery and agent guidance](../architecture.md#67-discovery-and-agent-guidance)
  shows how the skill files, the resolver and the discovery routes fit together.
- [Architecture: an agent's proxied request](../architecture.md#61-an-agents-proxied-request)
  shows where the policy check sits in the request flow.
- [ADR-0006](../adr/0006-route-request-policy.md) records the request policy,
  canonical paths and the GraphQL limit.
- [ADR-0007](../adr/0007-agent-guidance-and-service-skills.md) records why
  the skill files live in `skills/`, and the service rule.
- [Services](../services/README.md) has the GitHub, Slack and Linear pages,
  with the recommended GitHub deny list.
- [Quickstart](../guide/00-quickstart.md) sets Locksmith up, so you can try a
  route yourself.
- [Journey 11](../guide/11-route-request-policy.md) builds the checks-only route
  step by step.
- [The GitHub skill](../../skills/locksmith-github/SKILL.md) is what an agent
  reads.

<!--
Sources for the figures and claims in this draft (feature folder unless noted):
- The 403 with X-Accepted-Github-Permissions: checks=read. Source: AGENT-412 spec "Why now".
  It was measured on staging on 2026-11-29. The measurement records no caller, so the opening
  says "a request". Agents that wait on merges need to see which check failed: AGENT-412 spec
  "Who it is for".
- Fine-grained tokens lack Checks; a classic repo token reads check runs. Source: AGENT-412 spec.
  It acts on every repository its user reaches, with that user's rights: docs/services/github.md,
  "Classic repo token fenced by a deny list".
- The proxy never gives the agent the credential, though an upstream that echoes request headers
  could. Source: docs/architecture.md section 3, which puts such an upstream outside the guarantee.
- The staging check in the closing: AGENT-412 progress.md, entry 2026-11-30 15:20Z, and F-012 in
  feature_list.json. F-012's test sends the agent's token (AGENT_TOKEN). The checks route
  returned 200. On one of the two repositories it listed a non-Actions check. The same call on the
  fine-grained route returned 403. A POST returned 403 request_not_allowed, with no upstream status
  and an unchanged comment count.
- An agent granted the checks-only route can read its request policy in /tools, and in a /skill
  fetched with its bearer token. A route with no policy has no such section. Source: ADR-0006
  "Agents see the policy"; qa/smoke/test_agt_request_policy.py;
  tests/route_request_policy_discovery_test.rs. A client certificate also authenticates /tools
  where the listener accepts one, but /skill personalizes only with an Authorization header
  (src/auth.rs).
- A binding's method policy narrows Slack-style method names and can't express REST paths with ids
  in them: ADR-0006 "Context"; ADR-0001.
- A binding's method policy is enforced but not shown to an agent, so the thesis names the request
  policy. Neither `src/registrations/api.rs` nor src/skill/personal.rs renders it, and
  docs/agents/http-services.md says both policies are enforced.
- The policy refuses a path rather than normalize it: ADR-0006 "Refuse non-canonical paths, never
  normalize". src/proxy/policy.rs matches the raw, still-encoded path. A method override in a query
  or body is invisible to the policy and passes wherever its method passes: ADR-0006
  "Consequences".
- An agent calls with its own bearer token or client certificate: docs/reference/glossary.md
  ("agent"); docs/agents/quickstart.md. Under an mtls listener a request without a certificate is
  refused: docs/architecture.md section 6.1.
- Six reads on the checks-only route: AGENT-412 spec C16; docs/services/github.md "Checks-only route".
  Journey 11 builds it on api.github.com by default, with no metadata.service, so the host makes it
  GitHub's.
- Much of the setup lived in private scripts: spec "Why now" and "Prior work" (the private site
  recipes). Journey 11 and the Slack and hosted-Linear operator pages were already public.
- An agent's requests use the classic token only when the policy passes them: an allow rule matches
  and no deny rule does. The broker health probe is not an agent request, and the policy doesn't
  check it. Source: ADR-0006 "Decision"; docs/reference/cli-reference.md.
- Two review findings (underscore override headers; /repositories/<id> alias): AGENT-412 retro,
  "Whether it was right" and "Smaller". The GitHub page's doc checks then found more gaps, such as
  /organizations/<id>, and five of them became deny rules. Others stay open, and the page names
  some, such as Pages and topics. Source: evidence/D-002/check-run1.md and check-run3.md;
  evidence/D-002/verification.md, "Deny list"; docs/services/github.md.
- 20 deny rules, each refused 403 request_not_allowed with 0 stub records:
  evidence/D-002/verification.md (CP3). The probes go through a route whose upstream is the stub:
  qa/uat/test_services_github.py.
- The main route allows everything and denies a list of destructive and administrative calls.
  Source: AGENT-412 spec (the main route); ADR-0006 "Consequences"; the recommended deny list in
  docs/services/github.md, which says it doesn't cover every setting. The list also refuses reads
  under /orgs/, the alias paths and GraphQL, hence "mostly".
- GraphQL denied, gh pr create fails: spec C15; docs/services/github.md "GraphQL". A path can't
  fence it: the same page and ADR-0006 "Consequences". The page tells the operator to give an agent
  that needs GraphQL a fine-grained route.
- Five skills (generic plus four service skills), each service skill byte-identical at
  /skill/<name>, inlining:
  spec C3, C4; ADR-0007.
- The policy /skill and /tools render comes from the stored policy that enforcement reads: ADR-0006
  "Agents see the policy". Skill text is fixed at build time, so the post claims no drift only for
  the rendered policy.
- Seeded codex agent read "No tools currently available to you.": evidence/F-004/verification.md
  and base-57e563b-seeded-codex-personal.md; spec "Prior work" (/skill origins).
- UAT 59 PASS at the base: spec "Baseline"; 88 PASS: evidence/D-009/uat-full-release.txt.
- Quickstart doc check runs 1-3 each found one blocking two-terminal gap: progress.md, D-005
  session entry, and each run's report has exactly one blocking finding.
  Each run also reran the UAT, which passed the page: evidence/D-005/check-run1.md to check-run3.md.
  The gaps were the token, the PATH, and a source-build PATH relative to $PWD.
- The docs lint checks links and private context on the current docs, not docs/archive. It checks
  sentence length, step length and the glossary's Avoid words only on the pages it lists as
  styled. Source: the qa/tests/test_docs_lint.py docstring; spec C9. It checks relative links
  only. It looks for bare private IPv4 addresses, host names under .internal, .lan, .home.arpa or
  .corp, and emails outside example.com, example.org and example.net. Its PRIVATE_EXCEPTIONS list
  has four entries, each a file and a pattern.
- A /skill request with an Authorization header is authenticated and, on success, gets the
  personalized form. Without the header, even a certificate-only request gets the generic text.
  The personalized form lists the agent's eligible routes and the request policy of each listed
  route that has one. Eligible means the agent is active, the grant holds, the route is active,
  and any request policy it has is valid: `src/registrations/admission.rs`, discoverable. It inlines each service's guide
  once. Source: src/auth.rs;
  src/skill/personal.rs; docs/agents/quickstart.md; docs/reference/skill-reference.md.
- The service rule: an explicit metadata.service, then the upstream host, then the Codex profile.
  Source: ADR-0007 (the service resolver); CHANGELOG.md, 3.0.0; `src/registrations/profile.rs` says
  the profile selects the Codex fixups. A GitHub Enterprise Server route, or the git route on
  github.com, needs metadata.service: ADR-0007 "Consequences"; docs/services/github.md.
- Three-step quickstart (Step 1/3 to 3/3): spec Intent item 3; evidence/D-005/verification.md.
- Locksmith 3.0.0: the v3.0.0 tag (skills/ and docs/services/ both in it) and spec "Release".
  Some guidance prose stays in src/skill/personal.rs (ADR-0007), so the post says its skills shipped
  in skills/, not all its guidance.
- The Codex special case was keyed on the route name. The personalized /skill read only kind tool.
  Source: spec "Prior work" (/skill origins).
- /tools and /models name service and skill for each route whose service resolves, and omit both
  otherwise. Source: CHANGELOG.md, 3.0.0 "Added" (the /tools and /models entry); ADR-0007;
  docs/agents/quickstart.md. A model route such as codex appears in /models, not /tools:
  docs/reference/wire-contract.md.
- Private skills for Slack and Linear only; no GitHub skill existed. Source: spec "Who it is for",
  "Prior work" and C23. They hard-coded one deployment's address and route names: spec "Why now".
- Three method-override headers: ADR-0006 and METHOD_OVERRIDE_HEADERS in src/proxy.rs at v3.0.0.
- Operator pages for GitHub, Slack and Linear only: docs/services/README.md at v3.0.0.
- The UAT runs against local stubs: qa/uat and qa/fakes at v3.0.0.
-->
