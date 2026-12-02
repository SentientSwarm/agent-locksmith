# ADR-kind-taxonomy: Give every route one of three kinds, tool, model or infra

Status: Accepted  
Date: 2026-12-02

## Context

Locksmith fronts upstreams that agents use in different ways. A language model takes
prompts, is often priced per token and often streams its answer. A search or code-hosting
API answers with documents and is picked for what it does. Some entries exist only for the
operator and are never meant for an agent.

When every route appeared in one `/tools` list, an agent choosing a model also read every
tool. Keeping operator-only entries away from agents meant denying each one in every agent's
tool ACL. An upstream with no `auth` field could be deliberately public, or its key could
have been forgotten, and nothing told the two apart.

The decision was first recorded in an earlier stack-level design record dated 2026-05-06. A
second record, dated 2026-06-10, applied it to agents' own chat endpoints. This ADR restates
both from the code as built. Line citations refer to commit `ee0beeb`.

## Decision

**Three kinds, and no fourth.** `Kind` has the values `model`, `tool` and `infra`
(`src/registrations/kind.rs:18-22`). The `registrations` table enforces the same three
values with a CHECK constraint (`migrations/0002_registrations.sql:17`).

- `model`: a model-shaped upstream, such as a language, embedding, audio or image model.
- `tool`: any other upstream an agent calls, such as search, code hosting or document fetch.
- `infra`: an operator-only entry, which agents can neither discover nor call.

**Agents discover tool and model routes separately.** `GET /tools` lists `tool` routes and
`GET /models` lists `model` routes (`src/app.rs:523-524`). A route appears only when its
kind matches, the agent is active and granted, and the route is active. Any request policy
on it must also be valid (`src/registrations/admission.rs:183-191`). There is no `GET /infra`.

**Infra routes have no agent surface.** The proxy's admission query reads only `tool` and
`model` rows (`src/registrations/admission.rs:74`). So an `infra` route is never forwarded
to, whatever an agent's grants say. Operators manage `infra` entries under
`/admin/operator/infra/`, and the seed catalog ships none.

**One name, one kind.** Route names share one namespace, because the name is the table's
primary key (`migrations/0002_registrations.sql:16`). The admin API refuses a write that
would change an existing route's kind with `409 wrong_kind`
(`src/registrations/api.rs:666-670`). Grants name routes, not kinds: the tool ACL checks the
route name alone (`src/proxy.rs:514`).

**Authless is stated, never implied.** The admin API refuses a `tool` or `model` route
written without an `auth` field with `400 auth_required`
(`src/registrations/api.rs:619-621`). The seed loader refuses one too
(`src/registrations/seed_loader.rs:284-292`). A broker route may omit it. An edit then keeps the
route's broker key while its destination is unchanged, and a new broker route starts without
one. `auth: none` is accepted on both kinds, so a local model server such as Ollama runs
without a key. An `infra` entry written without `auth` gets none.

One path predates this rule. At each startup, the deprecated migration of YAML
`config.tools` entries still runs. It turns an entry without `auth` into an authless `tool`
route (`src/registrations/legacy_bootstrap.rs:62-63`).

**An agent's chat endpoint is a model route.** When a program reaches another agent's chat
endpoint through Locksmith, that endpoint is an ordinary `model` route. Locksmith has no
`agent` kind and no agent-facing `GET /agents`. In Locksmith, "agent" always means the caller holding a
bearer token or client certificate.

## Consequences

- An agent reads only the list it needs. A model picker calls `/models` and never sees the
  search tools.
- Operator-only entries stay away from agents by construction, without a deny entry in every
  agent's tool ACL.
- Outside the deprecated YAML migration, an authless route is a choice the operator wrote
  down, not a forgotten key.
- A route's kind is fixed once it exists. Changing it means deleting the route and creating
  it again. Deleting a route drops its account bindings and removes it from reviewed grants
  (`migrations/0009_explicit_http_grants.sql:7-18`).
- Operators use three CLI families, `locksmith tool`, `locksmith model` and `locksmith infra`.
  They share one implementation, `src/cli/commands/registration.rs`.
- `infra` has no use inside Locksmith today. The seed catalog ships no `infra` entry, and the
  proxy never forwards to one.
- Adding a kind costs a migration and changes to the enum, the CHECK constraint, the
  admission query and the CLI. A new kind, such as one for agent endpoints, needs a new ADR
  that supersedes this one.

## Alternatives considered

- **`llm` instead of `model`.** Rejected: embedding, reranker, audio and image services aren't
  language models, and renaming the kind later would break the wire format.
- **A namespace per kind**, so that `anthropic` could be both a model and a tool. Rejected:
  grants would then need the kind as well as the name, or operators would have to
  disambiguate when granting. One namespace is a simpler rule to rely on.
- **No `auth` field means authless.** Rejected: a forgotten key and a deliberately public
  upstream looked the same. Requiring `auth: none` costs the operator one line.
- **Refusing `auth: none` on model routes.** Rejected: local inference servers such as Ollama
  and LM Studio run without auth by default.
- **An `agent` kind, with `GET /agents`.** Rejected: "agent" already names the caller, so it
  would name both ends of the proxy. No client needed the listing, because each chat endpoint
  lists its own models. A fourth kind also costs a migration and changes wherever the kind
  is enforced.
- **Agent chat endpoints as `tool` routes.** Rejected: a chat endpoint is prompt-shaped,
  priced per token and streams, which is what `model` means.
