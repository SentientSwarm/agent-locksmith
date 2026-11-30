use crate::auth_v2::AgentIdentity;
use crate::registrations::Service;
use serde_json::Value;

/// `tools` and `models` are the agent's `/tools` and `/models` listings.
/// `guide` returns a service's embedded skill (`skills/locksmith-<svc>/SKILL.md`)
/// when one ships; each service with a listed HTTP or model route gets it
/// inlined once, after the connection policy (AGENT-414 C3).
pub(super) fn render(
    identity: &AgentIdentity,
    tools: &[Value],
    models: &[Value],
    guide: impl Fn(Service) -> Option<&'static str>,
) -> String {
    let mut http = Vec::new();
    let mut native = Vec::new();
    let mut compact = Vec::new();
    for value in tools {
        let Some(entry) = entry(value) else { continue };
        match value["type"].as_str() {
            Some("api") if entry.2.starts_with("/api/") => http.push(entry),
            Some("mcp") if entry.2.starts_with("/mcp/") => {
                native.push(entry);
                if let Some(path) = value["compact_path"]
                    .as_str()
                    .filter(|p| p.starts_with("/mcp/") && p.ends_with("/compact"))
                {
                    compact.push((entry.0, entry.1, path));
                }
            }
            _ => {} // Unknown projection shapes are not an invitation to guess a route.
        }
    }
    // Model routes are HTTP routes listed by /models (C5).
    let model: Vec<_> = models.iter().filter_map(http_entry).collect();
    // (route name, service) for every listed HTTP or model route with one.
    let services: Vec<(&str, Service)> = tools
        .iter()
        .chain(models)
        .filter_map(|v| Some((http_entry(v)?.0, Service::parse(v["service"].as_str()?)?)))
        .collect();
    let id = code(&identity.public_id);
    let name = display(&identity.name);
    let mut out = format!(
        "\n---\n\n## Personalized for `{name}`\n\nYou're authenticated as **{name}** (`public_id={id}`).\n\n### Tools eligible under your ACL\n\nThese are connections, not native callable-tool inventory.\n"
    );
    if http.is_empty() && native.is_empty() && model.is_empty() {
        out.push_str("\n_No tools currently available to you._ No eligible active connection is visible. Ask your operator to inspect current grants, catalog activation and intended policy.\n");
    }
    table(&mut out, "HTTP connections", &http);
    for value in tools {
        request_policy(&mut out, value);
    }
    table(&mut out, "Model connections", &model);
    for value in models {
        request_policy(&mut out, value);
    }
    table(&mut out, "Native MCP connections", &native);
    table(&mut out, "Opt-in compact MCP connections", &compact);
    if !compact.is_empty() {
        out.push_str("\nFor an explicitly listed compact path: initialize, notifications/initialized, tools/list, search, full describe, then invoke with that handle and contract_digest. Decode search/describe JSON from the single text block. Never reuse a standard session on compact or automatically retry an ambiguous call through another route.\n");
    }
    if !services.is_empty() {
        out.push_str("\n#### Service guides\n\nRead a connection's service guide before calling it. Each one is also inlined at the end of this document.\n\n");
        for (name, service) in &services {
            out.push_str(&format!(
                "- `{}`: Service guide: `{}`\n",
                code(name),
                service.skill_path()
            ));
        }
    }
    out.push_str("\nThis list shows ACL eligibility, not account binding existence or source health.\nA listed connection can still refuse calls. Native tools/list may be empty even when the connection is visible.\n");
    if !http.is_empty() || !model.is_empty() {
        out.push_str(
            r#"
### Call an HTTP connection

Choose the HTTP method, operation path, query/body and response type from the
optional http_service descriptor in authenticated /tools, or the service's
public API docs for legacy entries. Append the operation path to that entry's
public /api path. Do not infer a chat endpoint from the connection name.

```
curl -fsS -X <METHOD> -H "Authorization: Bearer $LOCKSMITH_TOKEN" \
  http://<locksmith>/api/<tool>/<upstream-path>
```

Use the operator's verified HTTPS listener for remote access. Locksmith strips
your Authorization and injects only the deliberately selected upstream credential.
"#,
        );
        out.push_str(
            &include_str!("../../skills/locksmith/references/personal-http.md")
                .replace("{{public_id}}", &id),
        );
    }
    if !native.is_empty() {
        out.push_str(
            r#"
### Call a native MCP tool

Use the listed /mcp path and the native request sequence above. Initialize,
send notifications/initialized, then tools/list for complete public input/output
schemas before tools/call. Connection permission and selection do not grant a
tool. Construct only public arguments; protected fixed inputs are omitted.
Do not send HTTP service operations through /api for these connections.

### Native diagnosis (operator-facing)

Read local state first; these GET-backed commands do not contact an upstream:

```
"#,
        );
        out.push_str(&format!("locksmith --format json tool mcp show <connection> --agent {id}\nlocksmith --format json agent mcp-grants show <connection> --agent {id}\nlocksmith agent credentials list {id}\nlocksmith audit query --agent {id} --since-ms <ms>\n```\n"));
        out.push_str("\nUse the native repair steps above: current observation/review/grant and explicit None/live StoredBearer or owner-selected controlled OAuth, then a fresh session when needed. Controlled refresh changes authority and requires reobserve/review/regrant; reconnect also requires select-oauth. HTTP env/op/header/OAuth recipes do not apply. Missing outcomes remain unknown; do not replay or switch accounts.\n");
    }
    out.push_str(&format!(
        "\n### Connection policy\n\n- **Allowlist**: {}\n- **Denylist**: {}\n\nThese connection-level lists do not describe native tool grants. Native calls also require current per-agent reviewed contracts. Only your operator changes policy; re-fetch discovery after a deliberate change.\n",
        policy(identity.tool_allowlist.as_deref(), "(no connection grants)"),
        policy(identity.tool_denylist.as_deref(), "(none)"),
    ));
    // C3: each service skill once, in a fixed order, only for services the
    // agent has a listed route for; a service without a shipped skill adds
    // nothing here (its guide line above still names the path).
    for service in Service::ALL {
        if !services.iter().any(|(_, s)| *s == service) {
            continue;
        }
        if let Some(skill) = guide(service) {
            out.push_str(&format!(
                "\n## Service guide: {}\n\n{}",
                service.title(),
                inline(skill)
            ));
        }
    }
    out
}

/// An ATX heading line: one to six `#` then a space or the end of the line.
fn is_heading(line: &str) -> bool {
    let rest = line.trim_start_matches('#');
    (1..=6).contains(&(line.len() - rest.len())) && (rest.is_empty() || rest.starts_with(' '))
}

/// An entry the HTTP or Model table lists: `type: api` with an `/api/` path.
fn http_entry(value: &Value) -> Option<(&str, &str, &str)> {
    entry(value).filter(|e| value["type"].as_str() == Some("api") && e.2.starts_with("/api/"))
}

/// A SKILL.md as a section of this document: frontmatter and the leading
/// `# ` title removed (the `## Service guide` heading replaces it), and every
/// other heading outside a code fence one level deeper, so the skill nests
/// under that heading.
pub(super) fn inline(skill: &str) -> String {
    let body = skill
        .strip_prefix("---\n")
        .and_then(|rest| {
            rest.find("\n---\n")
                .map(|end| &rest[end + "\n---\n".len()..])
        })
        .unwrap_or(skill)
        .trim_start_matches('\n');
    let body = match body.split_once('\n') {
        Some((first, rest)) if first.starts_with("# ") => rest.trim_start_matches('\n'),
        None if body.starts_with("# ") => "",
        _ => body,
    };
    let mut out = String::with_capacity(body.len() + 64);
    let mut fence: Option<&str> = None;
    for line in body.lines() {
        let marker = ["```", "~~~"]
            .into_iter()
            .find(|m| line.trim_start().starts_with(m));
        match (fence, marker) {
            (None, Some(m)) => fence = Some(m),
            (Some(open), Some(m)) if open == m => fence = None,
            _ => {}
        }
        if fence.is_none() && marker.is_none() && is_heading(line) {
            out.push('#');
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn entry(value: &Value) -> Option<(&str, &str, &str)> {
    Some((
        value.get("name")?.as_str()?,
        value
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or(""),
        value.get("path")?.as_str()?,
    ))
}

fn table(out: &mut String, title: &str, entries: &[(&str, &str, &str)]) {
    if entries.is_empty() {
        return;
    }
    out.push_str(&format!(
        "\n#### {title}\n\n| Connection | Description | Public path |\n|---|---|---|\n"
    ));
    for (name, description, path) in entries {
        out.push_str(&format!(
            "| `{}` | {} | `{}` |\n",
            code(name),
            display(description),
            code(path)
        ));
    }
}

/// AGENT-412 (C13): one subsection per HTTP connection that carries a route
/// request policy in `/tools`, listing its rules as `METHODS PATH`.
fn request_policy(out: &mut String, value: &Value) {
    // Only entries the HTTP or Model table listed (same test as `render`).
    if http_entry(value).is_none() {
        return;
    }
    let Some(name) = value["name"].as_str() else {
        return;
    };
    let Some(policy) = value.get("request_policy").filter(|p| p.is_object()) else {
        return;
    };
    let allow = rules(&policy["allow"]);
    let deny = rules(&policy["deny"]);
    if allow.is_empty() {
        return; // `allow` is never empty in a valid policy; don't guess.
    }
    out.push_str(&format!(
        "\n#### Request policy for `{}`\n\nAllowed requests:\n\n",
        code(name)
    ));
    for rule in &allow {
        out.push_str(&format!("- `{rule}`\n"));
    }
    if !deny.is_empty() {
        out.push_str("\nRefused requests:\n\n");
        for rule in &deny {
            out.push_str(&format!("- `{rule}`\n"));
        }
    }
    out.push_str("\nA request outside this policy returns 403 `request_not_allowed` before any upstream call.\n");
}

/// Render each `{methods, path}` rule as one escaped `METHODS PATH` line.
fn rules(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|rules| {
            rules
                .iter()
                .filter_map(|r| {
                    let methods = r["methods"]
                        .as_array()?
                        .iter()
                        .map(Value::as_str)
                        .collect::<Option<Vec<_>>>()?
                        .join(",");
                    Some(code(&format!("{methods} {}", r["path"].as_str()?)))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn policy(values: Option<&[String]>, absent: &str) -> String {
    values
        .map(|v| {
            format!(
                "`[{}]`",
                v.iter().map(|s| code(s)).collect::<Vec<_>>().join(", ")
            )
        })
        .unwrap_or_else(|| format!("`{absent}`"))
}

/// Display untrusted catalog/identity text as one line, never Markdown structure.
fn display(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        if c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            out.push(' ');
        } else if matches!(
            c,
            '&' | '<' | '>' | '|' | '`' | '*' | '_' | '[' | ']' | '\\'
        ) {
            out.push_str(&format!("&#{};", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

// Emphasis characters are literal inside code spans and command fences. Preserve
// generated public IDs (which can contain underscores) for executable repair.
fn code(value: &str) -> String {
    display(value).replace("&#95;", "_").replace("&#42;", "*")
}
