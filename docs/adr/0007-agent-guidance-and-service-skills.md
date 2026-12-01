# ADR-0007: Vend agent guidance from skills/ and name each route's service

Status: Accepted  
Date: 2026-11-30

## Context

Locksmith tells an agent how to use it through `GET /skill`: a generic text for
anyone, and a personalized one, for an authenticated agent, that adds the
routes that agent may call. Before 3.0.0 that text lived under `src/`
(`src/skill_template.md` and `src/skill/*.md`) and covered Locksmith itself:
how to call a route, how to read a refusal, how native MCP works. It said
nothing about the services behind the routes. An agent with a GitHub route had
to learn GitHub's REST paths, pagination and failure shapes elsewhere, and so
did one with Slack or Linear.

Provider guidance existed for one service only, codex, as a section of the
personalized text. It was chosen by route name (`e.0 == "codex"` in the
personalized renderer), while the proxy chooses codex behaviour by upstream or
explicit profile (`RouteProfile::effective`, `src/registrations/profile.rs:43`).
A renamed route lost its guidance. The personalized text also read only the
tool listing, so the seeded codex route, a model route, was invisible: its
agent read "No tools currently available" above nothing about codex.

Three questions follow. Where does agent-facing text live, so that new service
guidance doesn't copy a monolith embedded from `src/`? How does Locksmith know
which service a route fronts? And how does an agent get that service's
guidance: inline, by a separate fetch, or both?

## Decision

**`skills/` is the single source of agent guidance.** Every agent-facing text
lives in a top-level `skills/` directory, one directory per skill, in the
Agent Skills format (a `SKILL.md` with `name`, `description`, `license` and
`metadata.version` frontmatter). The skill documents stay out of `src/`. The
personalized `/skill` adds short generated sections from
`src/skill/personal.rs` (the route list, the HTTP and native call recipes and
native diagnosis commands), because they name the agent's own routes. The
binary embeds the files at build time with `include_str!`: the generic skill
from `skills/locksmith/SKILL.md` plus its `references/` (`src/skill.rs:10`),
and each service skill from `skills/locksmith-<service>/SKILL.md`
(`src/skill.rs:24`). A served service skill is therefore its repo file, byte
for byte, for the binary's version; the generic skill is its files joined in a
fixed order. `qa/tests/test_skills.py` checks the format, and its
`metadata.version` must equal Cargo's version. A unit test fails when a
directory under `skills/` has no row in the embedded table
(`src/skill/tests.rs:492`).

**Codex is a service skill like the others.** The codex section became
`skills/locksmith-codex/SKILL.md`, one of four service skills with GitHub,
Linear and Slack. One mechanism carries all provider guidance, so codex gets
no special case in the renderer.

**A service resolver names each route's service.** `Service::effective`
(`src/registrations/service.rs:89`) decides, for an `http` route only:

1. An explicit `metadata.service` wins. It must be `codex`, `github`, `linear`
   or `slack`. Any other value, and any value on a native MCP route, is
   refused before anything is stored (`src/registrations/service.rs:111`).
   Route PUT answers 400 `bad_request` / `invalid_metadata`
   (`src/registrations/api.rs:540`). The seed loader refuses the whole
   catalog (`src/registrations/seed_loader.rs:198`), and the daemon does not
   start.
2. Otherwise the upstream host decides, by exact host, ASCII case-insensitive,
   with no explicit non-default port: `api.github.com` is github, `slack.com` and
   `files.slack.com` are slack, `api.linear.app` is linear
   (`src/registrations/service.rs:70`).
3. Otherwise a route whose effective profile is codex is codex.

Native MCP routes never resolve. A stored value outside the four, which only a
row written before 3.0.0 can hold, resolves to no service rather than falling
back to the host. The operator named a service explicitly, and guessing
another could point an agent at the wrong guide. The shape mirrors
`RouteProfile`: explicit wins, else infer. Existing routes to the public hosts
get their service with no re-put; a GitHub Enterprise host, a test stub or a
second hostname opts in with `--metadata service=<name>`. The value lives in
registration metadata, not a column, so there is no migration.

**Discovery names the service and its skill.** `/tools` and `/models` add
`service` (the wire value) and `skill` (the path `/skill/locksmith-<service>`)
to each listed route that resolves (`src/registrations/api.rs:80`). Routes that
don't resolve carry neither key. Both are additive fields on an existing
listing.

**`GET /skill/{name}` serves each embedded skill.** The names are `locksmith`
(the generic text, the same bytes as unauthenticated `/skill`) and the four
service skills (`src/app.rs:519`, `src/skill.rs:46`). The response is the same
for every caller: no catalog, identity or inventory goes into it. It is
auth-optional like `/skill` (`src/auth.rs:46`); a bearer, when sent, is checked
but never personalizes the body. It is `text/markdown; charset=utf-8` with
`Cache-Control: public, max-age=86400`. Any other name, including an empty one
(`/skill/`, routed separately because `{name}` never matches an empty
segment, `src/app.rs:522`), is 404 `not_found` with a fixed message that never
echoes the name.

**The personalized `/skill` inlines each service's skill once.** It reads both
listings, tools and models (`src/app.rs:651`). Model routes get their own
table and their request-policy subsections, like tool routes. A
`#### Service guides` list names each listed route's service skill. After the
connection policy, each service the agent has at least one listed route for
gets its skill inlined once, in a fixed order, under `## Service guide:
<Service>` (`src/skill/personal.rs:127`). Inlining drops the skill's
frontmatter and `# ` title and pushes every other heading outside code fences
one level deeper (`src/skill/personal.rs:157`), so the document keeps one
heading tree. A unit test holds the personalized text for an agent with every
service under 1,500 lines (`src/skill/tests.rs:393`). One fetch stays enough
for an agent, as it was for codex; `/skill/{name}` gives a stable copy to
install or cache.

**Templated operations stay in skill text.** `http_service` descriptors keep
literal paths only. A skill describes `/repos/{owner}/{repo}/...` operations as
prose and examples, and no schema change is made for them.

**Skill text is public.** A skill ships in a public binary and repo, so it
names no deployment, host, workspace or organisation beyond documentation
placeholders (`example-org`, `example-workspace`). The repo's docs lint
(`qa/tests/test_docs_lint.py`) checks generic shapes: private IPv4 ranges, CGNAT
addresses, hostnames ending `.internal`, `.lan`, `.home.arpa` or `.corp`, and
emails outside the example domains. A deployment that wants to check its own
names sets `LOCKSMITH_PRIVATE_TERMS_FILE` to a file of patterns kept outside
the repo. No list of private names is committed, since committing one would
publish it.

## Consequences

Adding a service is a code change, not configuration. It needs a skill
directory, a row in `SERVICE_SKILLS`, a `Service` variant with its host rule,
and a release. The tests named above fail until the parts agree. An operator
can't add guidance for their own service through the admin API. Their agents
get the generic skill, plus the route's `http_service` descriptor in `/tools` or `/models`
when the operator set one.

Skill text is versioned with the binary. An agent that fetches
`/skill/locksmith-github` gets the text of the Locksmith version it talks to,
and the repo file at that tag is the same text. Every version bump edits
`metadata.version` in each `SKILL.md`, which `test_skills.py` enforces.

The personalized `/skill` grows with each service an agent can reach. Each
service's skill is inlined once, however many of that service's routes the agent
has. The 1,500-line test covers one route per service, not the worst case: the
route list and call recipes still grow by a few lines per route. A long skill costs
every agent that reaches the service, so service skills stay short and push
detail to examples.

Host inference covers only the public hosts. A GitHub Enterprise server, a
proxy front or a test stub resolves to no service until the operator sets
`metadata.service`. The git smart-HTTP route on `github.com` is not
`api.github.com`, so it needs `--metadata service=github` too. Without it, the
route still works, but its agent gets no GitHub guide from it.

A pre-3.0.0 row holding a `metadata.service` outside the four lists without a
service. A re-put with a valid value, or without the key, fixes it.

Discovery and `/skill` stay outside admission. They show current eligibility
and the service a route fronts. They never attest that the route's credential
works, and fetching them contacts no upstream.

Future consumers of `skills/` are named here and not built:

- **MCP `initialize` instructions.** A native MCP route could return the
  matching skill text in its `instructions` field.
- **A skills discovery index.** A listing of the embedded skills (names,
  descriptions, paths) for agents that install skills by index, in the style
  of `llms.txt`.

Both would read the same embedded files, so neither needs a second source.

## Alternatives considered

**Key the service on `metadata.provider`.** Rejected: the seed already sets
`provider: github` on the Copilot model route (`seed/catalog.yaml:252`), which
is not GitHub's REST API. Reusing the key would hand the GitHub guide to a
model route. A new key with a closed set of values says exactly one thing.

**Match on route name** (`github`, `slack-*`), as the old codex check did.
Rejected: operators name routes freely (`github-api-example-org`), and the
proxy already decides provider behaviour by upstream and profile. Two rules for
one fact drift apart; the codex gap was that drift.

**Serve service skills only at separate endpoints**, with no inlining. Rejected
as the only path: an agent would need a second fetch per service and would
have to know to make it. Inlining keeps one fetch enough. The endpoints ship as
well, for installation and caching.

**A `service` column on `registrations`.** Rejected: it needs a migration for a
value that only discovery reads, and route PUT already carries metadata.

**Templated `http_service` descriptors** for paths like
`/repos/{owner}/{repo}/pulls`. Rejected for 3.0.0: it changes a public schema
and needs its own versioning and ADR. Skill text carries those operations
without one.
