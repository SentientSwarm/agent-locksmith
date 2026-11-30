use super::*;
use crate::auth_v2::AgentIdentity;
use serde_json::{Value, json};

fn ident_with(name: &str, allow: Option<&[&str]>, deny: Option<&[&str]>) -> AgentIdentity {
    AgentIdentity {
        id: 0,
        public_id: "TESTPID12345".into(),
        name: name.into(),
        tool_allowlist: allow.map(|s| s.iter().map(|t| t.to_string()).collect()),
        tool_denylist: deny.map(|s| s.iter().map(|t| t.to_string()).collect()),
    }
}

fn tools(pairs: &[(&str, &str)]) -> Vec<Value> {
    pairs
        .iter()
        .map(|(n, d)| json!({"name":n,"description":d,"type":"api","path":format!("/api/{n}")}))
        .collect()
}

/// BASE_FIXTURE (AGENT-414 I-001, reused by F-004): agent `narrow-agent`
/// granted one HTTP route `good` at /api/good with no upstream, so it resolves
/// to no service; no `codex` route and no model route.
fn base_fixture() -> (AgentIdentity, Vec<Value>) {
    (
        ident_with("narrow-agent", Some(&["good"]), None),
        tools(&[("good", "Allowed tool")]),
    )
}

fn sha256_hex(text: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// AGENT-414 I-001 recorded these at the base commit 4a5b088, before the skill
// text moved from src/ to skills/locksmith/; the move changed no byte.
// AGENT-414 F-001 then replaced the frontmatter (Agent Skills keys: name,
// description, license, metadata.version), so the generic and personalized
// values were re-recorded at F-001. The body after the frontmatter is still
// the base text: BASE_GENERIC_BODY_SHA256 is the base value, unchanged.
const BASE_GENERIC_SHA256: &str =
    "a8f66ab8a94be49b82acf0b96eb3e802d74e09b058fa9ad834edf1f2894bbe5b";
const BASE_GENERIC_BODY_SHA256: &str =
    "04878ed34c9011eac9513386d38828f10ef7ea5103d4c5153d1ea17e25ce0fa3";
const BASE_PERSONALIZED_SHA256: &str =
    "c8ebcb8eb3080ab15b8ced319b4fd7c29d4fddec1d251564a6bdf75090ec33b9";
/// personal::render alone (the text after SKILL_TEMPLATE); F-004 changes it.
const BASE_PERSONAL_RENDER_SHA256: &str =
    "49cb1f229acf80abb01aeae0c32e965eb36ac5e419e239aac769f4b1b0b76331";

/// The generic text after its closing frontmatter line.
fn after_frontmatter(text: &str) -> &str {
    let rest = text.strip_prefix("---\n").expect("frontmatter opens");
    let end = rest.find("\n---\n").expect("frontmatter closes");
    &rest[end + "\n---\n".len()..]
}

#[test]
fn skill_text_is_byte_identical_to_the_base_recording() {
    let (id, available) = base_fixture();
    let generic = render_unauthenticated();
    let personalized = render_authenticated(&id, &available);
    let personal_part = personal::render(&id, &available);
    assert_eq!(sha256_hex(&generic), BASE_GENERIC_SHA256, "generic /skill");
    assert_eq!(
        sha256_hex(after_frontmatter(&generic)),
        BASE_GENERIC_BODY_SHA256,
        "generic /skill body after the frontmatter"
    );
    assert_eq!(
        sha256_hex(&personalized),
        BASE_PERSONALIZED_SHA256,
        "personalized /skill for BASE_FIXTURE"
    );
    assert_eq!(
        sha256_hex(&personal_part),
        BASE_PERSONAL_RENDER_SHA256,
        "personal::render for BASE_FIXTURE"
    );
}

#[test]
fn unauthenticated_form_is_the_template_unchanged() {
    let s = render_unauthenticated();
    assert_eq!(s, SKILL_TEMPLATE);
}

#[test]
fn unauthenticated_form_does_not_leak_specific_model_ids() {
    // Operational hygiene: the unauth form must not leak per-
    // deployment model identifiers (specific models the operator
    // chose to load). It MAY reference well-known upstream
    // protocol patterns (anthropic, openai-compatible, codex)
    // because those are public protocol names, not deployment-
    // specific configuration — every locksmith deployment that
    // touches those upstreams looks the same shape.
    //
    // Hard line: model IDs (gpt-4, claude-opus, qwen-3.5,
    // gemma-3, llama-4) and operator-side env var names
    // (LM_API_KEY, ANTHROPIC_API_KEY) leak deployment shape and
    // must stay out of the template.
    let s = render_unauthenticated().to_lowercase();
    for forbidden in [
        "gpt-4",
        "gpt-3",
        "claude-opus",
        "claude-sonnet",
        "claude-haiku",
        "qwen3.",
        "qwen-3",
        "gemma-3",
        "gemma-4",
        "llama-3",
        "llama-4",
        "mistral-",
        "lm_api_key",
        "anthropic_api_key",
        "openai_api_key",
    ] {
        assert!(
            !s.contains(forbidden),
            "unauthenticated /skill must not mention deployment-specific \
                 model IDs or env var names; found '{forbidden}' in template"
        );
    }
}

#[test]
fn unauthenticated_form_advertises_personalized_form() {
    let s = render_unauthenticated();
    assert!(
        s.contains("personalized"),
        "unauth form must tell the caller about the authenticated form"
    );
    assert!(
        s.contains("Authorization: Bearer"),
        "unauth form must show the bearer auth shape so caller knows how to upgrade"
    );
}

#[test]
fn authenticated_form_includes_agent_name_and_public_id() {
    let id = ident_with("agent-alpha", Some(&["things"]), None);
    let available = tools(&[("things", "Things service")]);
    let s = render_authenticated(&id, &available);
    assert!(s.contains("agent-alpha"));
    assert!(s.contains("TESTPID12345"));
    // Tool table is rendered from the caller-provided list.
    assert!(s.contains("`things`"));
    assert!(s.contains("Things service"));
    // The unauth template is preserved verbatim at the top.
    assert!(s.starts_with(SKILL_TEMPLATE));
}

#[test]
fn authenticated_form_renders_tools_from_caller_provided_list() {
    // ACL filtering is the caller's responsibility (matches what
    // /tools does — `catalog_listing` applies the AgentIdentity
    // filter before returning). The renderer just emits whatever
    // it's given.
    let (id, available) = base_fixture();
    let s = render_authenticated(&id, &available);
    assert!(s.contains("`good`"), "tool in available list must appear");
    assert!(
        !s.contains("`bad`"),
        "tool not in available list must NOT appear in the personalized table"
    );
}

#[test]
fn authenticated_form_handles_empty_tool_list() {
    // Empty tool list (operator's allowlist excludes everything,
    // catalog is empty, etc.) → must render a friendly explainer
    // rather than a bare empty table.
    let id = ident_with("empty-agent", Some(&["nonexistent"]), None);
    let available: Vec<Value> = Vec::new();
    let s = render_authenticated(&id, &available);
    assert!(s.contains("No tools currently available to you"));
    assert!(!s.contains("`things`"));
}

#[test]
fn authenticated_form_codex_quirks_section_keyed_off_available_list() {
    // Phase G3 codex section appears when codex is in the agent's
    // available tools, regardless of whether it's also in allowlist
    // (the caller already filtered).
    let id = ident_with("codex-agent", Some(&["codex"]), None);
    let with_codex = tools(&[("codex", "OpenAI Responses API")]);
    let without_codex = tools(&[("wikipedia", "Wikipedia REST")]);
    assert!(render_authenticated(&id, &with_codex).contains("Codex quirks"));
    assert!(!render_authenticated(&id, &without_codex).contains("Codex quirks"));
}

#[test]
fn native_codex_does_not_receive_personalized_http_recipe() {
    let id = ident_with("agent", Some(&["codex"]), None);
    let listing =
        [json!({"name":"codex","description":"Native service","type":"mcp","path":"/mcp/codex"})];
    let s = render_authenticated(&id, &listing);
    let personal = s.split("## Personalized for").nth(1).unwrap();
    assert!(personal.contains("/mcp/codex"));
    assert!(!personal.contains("Codex quirks"));
    assert!(!personal.contains("/api/codex/responses"));
    assert!(!personal.contains("bearer=<ENV_VAR>"));
    assert!(personal.contains("tool mcp show"));
    assert!(personal.contains("agent mcp-grants show"));
}

#[test]
fn display_data_cannot_add_markdown_structure_or_unrelated_metadata() {
    let id = ident_with("agent`\n<script>", Some(&["a|b"]), None);
    let listing = [
        json!({"name":"odd`name","description":"line\r\n|[click](https://invalid) <b>*x*\\","type":"api","path":"/api/odd`name", "auth":{"value":"NEVER_RENDER_CUSTODY"},"metadata":{"private":"NEVER_RENDER_METADATA"}}),
    ];
    let s = render_authenticated(&id, &listing);
    let personal = s.split("## Personalized for").nth(1).unwrap();
    for forbidden in [
        "<script>",
        "<b>",
        "[click]",
        "*x*",
        "NEVER_RENDER_CUSTODY",
        "NEVER_RENDER_METADATA",
        "line\r\n|",
    ] {
        assert!(!personal.contains(forbidden), "{forbidden}");
    }
    assert!(personal.contains("odd&#96;name"));
    assert!(personal.contains("&#124;"));
    assert!(personal.contains("&#91;click&#93;"));
}

#[test]
fn incomplete_or_unknown_projection_does_not_get_a_guessed_recipe() {
    let id = ident_with("agent", None, None);
    let s = render_authenticated(
        &id,
        &[
            json!({"name":"missing-path","type":"api"}),
            json!({"name":"unknown-protocol","type":"future","path":"/future/unknown"}),
        ],
    );
    let personal = s.split("## Personalized for").nth(1).unwrap();
    assert!(!personal.contains("missing-path") && !personal.contains("unknown-protocol"));
    assert!(personal.contains("No tools currently available"));
}

#[test]
fn repair_commands_preserve_generated_public_id_underscores() {
    let mut id = ident_with("agent", Some(&["service"]), None);
    id.public_id = "generated_id_123".into();
    let body = render_authenticated(&id, &tools(&[("service", "HTTP")]));
    assert!(body.contains("locksmith agent credentials list generated_id_123"));
    assert!(!body.contains("generated&#95;"));
}

// AGENT-412 (F-008, C13): a route request policy in /tools renders under the
// HTTP table as one `METHODS PATH` line per rule.
fn with_policy(name: &str, description: &str, policy: Value) -> Value {
    json!({"name":name,"description":description,"type":"api","path":format!("/api/{name}"),"request_policy":policy})
}

#[test]
fn request_policy_renders_allowed_and_refused_lists_after_the_http_table() {
    let id = ident_with("agent", Some(&["checks", "main"]), None);
    let listing = [
        with_policy(
            "checks",
            "Check runs",
            json!({"allow":[{"methods":["GET","HEAD"],"path":"/repos/acme/*/commits/*/check-runs"}],"deny":[]}),
        ),
        with_policy(
            "main",
            "Main",
            json!({"allow":[{"methods":["*"],"path":"/**"}],"deny":[{"methods":["DELETE"],"path":"/**"},{"methods":["*"],"path":"/repos/*/*/hooks/**"}]}),
        ),
        json!({"name":"plain","description":"No policy","type":"api","path":"/api/plain"}),
    ];
    let s = render_authenticated(&id, &listing);
    let personal = s.split("## Personalized for").nth(1).unwrap();
    let table = personal.find("#### HTTP connections").unwrap();
    let checks = personal.find("#### Request policy for `checks`").unwrap();
    assert!(table < checks);
    let checks_section =
        &personal[checks..personal.find("#### Request policy for `main`").unwrap()];
    assert!(
        checks_section
            .contains("Allowed requests:\n\n- `GET,HEAD /repos/acme/*/commits/*/check-runs`\n")
    );
    assert!(
        !checks_section.contains("Refused requests"),
        "empty deny lists nothing"
    );
    assert!(checks_section.contains("403 `request_not_allowed` before any upstream call"));
    assert!(personal.contains("- `* /**`\n"));
    assert!(personal.contains("Refused requests:\n\n- `DELETE /**`\n- `* /repos/*/*/hooks/**`\n"));
    assert!(!personal.contains("Request policy for `plain`"));
}

#[test]
fn request_policy_text_cannot_add_markdown_structure() {
    let id = ident_with("agent", Some(&["odd|name"]), None);
    let listing = [with_policy(
        "odd|name",
        "desc`\n| x |",
        json!({"allow":[{"methods":["GET`"],"path":"/a|b\n```\n# h"}],"deny":[{"methods":["GET"],"path":"/x`y"}]}),
    )];
    let s = render_authenticated(&id, &listing);
    let personal = s.split("## Personalized for").nth(1).unwrap();
    for forbidden in ["a|b", "\n```\n# h", "GET`", "x`y", "desc`", "\n| x |"] {
        assert!(!personal.contains(forbidden), "{forbidden}");
    }
    assert!(personal.contains("Request policy for `odd&#124;name`"));
    assert!(personal.contains("- `GET&#96; /a&#124;b &#96;&#96;&#96; # h`\n"));
    assert!(personal.contains("- `GET /x&#96;y`\n"));
}

#[test]
fn request_policy_is_skipped_for_native_or_pathless_entries() {
    let id = ident_with("agent", None, None);
    let policy = json!({"allow":[{"methods":["GET"],"path":"/x"}]});
    let listing = [
        json!({"name":"nat","type":"mcp","path":"/mcp/nat","request_policy":policy}),
        json!({"name":"nopath","type":"api","request_policy":policy}),
    ];
    let personal = render_authenticated(&id, &listing);
    assert!(!personal.contains("Request policy for"));
}

/// AGENT-414 F-002: `GET /skill/{name}` serves exactly the skills under
/// skills/, and each service skill is its repo file byte for byte. A skill
/// added under skills/ without a SERVICE_SKILLS row (or a row left behind
/// after a removal) fails here.
#[test]
fn named_skills_match_the_skills_directory() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("skills");
    let mut on_disk: Vec<String> = std::fs::read_dir(&root)
        .expect("skills/ exists")
        .map(|e| e.expect("dir entry"))
        .filter(|e| e.path().join("SKILL.md").is_file())
        .map(|e| e.file_name().into_string().expect("utf-8 skill name"))
        .collect();
    on_disk.sort();
    let mut served: Vec<&str> = names().collect();
    served.sort();
    assert_eq!(served, on_disk, "SERVICE_SKILLS and skills/ differ");
    for name in names().filter(|n| *n != "locksmith") {
        let file = std::fs::read_to_string(root.join(name).join("SKILL.md")).unwrap();
        assert_eq!(named(name), Some(file.as_str()), "{name} is not its file");
    }
}

#[test]
fn named_locksmith_is_the_generic_skill() {
    assert_eq!(named("locksmith"), Some(render_unauthenticated().as_str()));
}

#[test]
fn named_refuses_everything_else() {
    for name in [
        "",
        "Locksmith",
        "LOCKSMITH",
        "../skill",
        "locksmith/references",
        "locksmith/references/codex.md",
        "references",
        "locksmith-gitlab",
        " locksmith",
        "locksmith\n",
    ] {
        assert_eq!(named(name), None, "{name:?} should not be served");
    }
}
