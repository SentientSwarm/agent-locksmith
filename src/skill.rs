//! Optional-auth agent guidance from the same safe projection as /tools.
//! Fetching guidance neither materializes credentials nor contacts an upstream.
use crate::auth_v2::AgentIdentity;
use crate::registrations::Service;
use serde_json::Value;
mod personal;
#[cfg(test)]
mod tests;

const SKILL_TEMPLATE: &str = concat!(
    include_str!("../skills/locksmith/SKILL.md"),
    "\n",
    include_str!("../skills/locksmith/references/native-mcp.md"),
    "\n",
    include_str!("../skills/locksmith/references/http.md"),
    "\n\n",
    include_str!("../skills/locksmith/references/http-repair.md"),
);

/// Service skills served at `GET /skill/{name}` besides `locksmith` (AGENT-414
/// C3): each is the repo file `skills/<name>/SKILL.md`, embedded at build time.
/// A skill added under `skills/` gets its row here; the unit test
/// `named_skills_match_the_skills_directory` fails until it does.
const SERVICE_SKILLS: &[(&str, &str)] = &[
    (
        "locksmith-codex",
        include_str!("../skills/locksmith-codex/SKILL.md"),
    ),
    (
        "locksmith-github",
        include_str!("../skills/locksmith-github/SKILL.md"),
    ),
    (
        "locksmith-linear",
        include_str!("../skills/locksmith-linear/SKILL.md"),
    ),
    (
        "locksmith-slack",
        include_str!("../skills/locksmith-slack/SKILL.md"),
    ),
];

/// The embedded skill served at `GET /skill/{name}`, or `None` for any other
/// name. `locksmith` is the generic `/skill` text. Public and deployment
/// independent: no catalog, identity or inventory goes into it.
pub fn named(name: &str) -> Option<&'static str> {
    if name == "locksmith" {
        return Some(SKILL_TEMPLATE);
    }
    SERVICE_SKILLS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, body)| *body)
}

/// Every name `GET /skill/{name}` serves, `locksmith` first.
pub fn names() -> impl Iterator<Item = &'static str> {
    std::iter::once("locksmith").chain(SERVICE_SKILLS.iter().map(|(n, _)| *n))
}

/// Generic, deployment-independent guidance. Certificate-only /skill is generic;
/// with Authorization present, existing listener authentication supplies identity.
pub fn render_unauthenticated() -> String {
    SKILL_TEMPLATE.to_string()
}

/// The embedded service skill for `service`, when one ships (AGENT-414 C3).
fn service_skill(service: Service) -> Option<&'static str> {
    named(service.skill_name())
}

/// Safe caller-filtered discovery entries, including their protocol and path:
/// `tools` is the `/tools` listing and `models` the `/models` listing. The
/// caller performs the shared catalog lookups; this renderer adds no
/// authority. Each service with an eligible HTTP or model route gets its
/// service skill inlined once (AGENT-414 C3, C5).
pub fn render_authenticated(identity: &AgentIdentity, tools: &[Value], models: &[Value]) -> String {
    format!(
        "{}{}",
        SKILL_TEMPLATE,
        personal::render(identity, tools, models, service_skill)
    )
}
