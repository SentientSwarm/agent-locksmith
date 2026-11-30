//! Optional-auth agent guidance from the same safe projection as /tools.
//! Fetching guidance neither materializes credentials nor contacts an upstream.
use crate::auth_v2::AgentIdentity;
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
const SERVICE_SKILLS: &[(&str, &str)] = &[];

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

/// Safe caller-filtered discovery entries, including their protocol and path.
/// The caller performs the one shared catalog lookup; this renderer adds no authority.
pub fn render_authenticated(identity: &AgentIdentity, available: &[Value]) -> String {
    format!(
        "{}{}",
        SKILL_TEMPLATE,
        personal::render(identity, available)
    )
}
