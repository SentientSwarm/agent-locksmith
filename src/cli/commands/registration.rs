//! Phase E.4 — shared CLI dispatch for the three registration kinds.
//!
//! `locksmith {tool, model, infra}` subcommands all reach the same admin
//! endpoints (`/admin/operator/{tools,models,infra}/<name>`); the only
//! per-kind variation is the URL segment and a few validation rules
//! (handled server-side). This module factors the option parser + HTTP
//! dispatch out of the three thin per-kind modules.

use clap::Args;
use serde_json::{Value, json};

use crate::client::{Auth, CliClient, CliError};
use crate::output::{Format, print};

/// Three registration kinds. Mirrors `agent_locksmith::registrations::Kind`
/// but lives in the CLI so we don't drag the lib's serde derives into the
/// binary. The URL segment matches the admin endpoint path.
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)] // variants are constructed in tool.rs / model.rs / infra.rs
// (cross-module construction trips dead-code analysis on
// bin targets in some workspace layouts).
pub enum CliKind {
    Tool,
    Model,
    Infra,
}

impl CliKind {
    pub fn url_segment(self) -> &'static str {
        match self {
            CliKind::Tool => "tools",
            CliKind::Model => "models",
            CliKind::Infra => "infra",
        }
    }
}

/// Shared `--upstream / --auth / --metadata / ...` option set. Used
/// verbatim by `tool put`, `model put`, `infra put`.
#[derive(Args, Debug)]
pub struct PutOpts {
    /// Native MCP requires explicit account selection and current reviewed per-tool grants.
    #[arg(long, value_parser = ["http", "mcp_streamable_http"])]
    pub protocol: Option<String>,
    /// Strict MCP JSON: protocol_version, allow_private_destination, optional compact (default false). Changing it clears existing connection/tool authority; configure before grants.
    #[arg(long)]
    pub mcp_config_file: Option<std::path::PathBuf>,

    /// Base URL. Tool/model require HTTP(S), without userinfo, query or fragment.
    #[arg(long)]
    pub upstream: String,

    /// Auth shape. Accepted forms:
    ///   `none`                         explicit authless tool/model
    ///   `header:<HEADER>=<ENV_VAR>`    inject `<HEADER>: <env-var-value>`
    ///   `bearer=<ENV_VAR>`             inject `Authorization: Bearer <env-var-value>`
    ///
    /// Tool/model require auth. Infra may omit it (defaults to None).
    #[arg(long)]
    pub auth: Option<String>,

    /// Egress: `direct` or `proxied`. Defaults to `direct` server-side.
    #[arg(long)]
    pub egress: Option<String>,

    /// Per-request timeout in seconds. Defaults server-side.
    #[arg(long = "timeout-request")]
    pub timeout_request: Option<u64>,

    /// Per-read idle timeout in seconds. Defaults server-side.
    #[arg(long = "timeout-idle")]
    pub timeout_idle: Option<u64>,

    /// Maximum size of the agent's request body forwarded upstream, in
    /// bytes. Larger bodies are refused with 400. Defaults server-side
    /// (10 MiB).
    #[arg(long = "body-limit")]
    pub body_limit: Option<u64>,

    /// Per-kind metadata. Repeatable: `--metadata modality=text --metadata
    /// provider=anthropic`. The CLI sends the merged JSON object to the
    /// server; per-kind required-field validation runs server-side.
    #[arg(long, value_parser = parse_metadata_kv)]
    pub metadata: Vec<(String, String)>,

    /// Replace metadata with the complete JSON value from a file (no merge).
    #[arg(long, conflicts_with = "metadata")]
    pub metadata_file: Option<std::path::PathBuf>,

    /// Slack workspace expected from auth.test before sealing any token. Immutable.
    #[arg(long)]
    pub slack_team_id: Option<String>,

    /// Optional description. Empty by default.
    #[arg(long)]
    pub description: Option<String>,

    /// PEM file of trust anchors for this route only (HTTPS upstreams).
    /// Replaces public roots for the route; an intermediate alone works.
    /// Omitting it on a later `put` clears it. `-` reads stdin.
    #[arg(long = "upstream-ca-file")]
    pub upstream_ca_file: Option<std::path::PathBuf>,

    /// Request profile: provider wire behaviour for this route. Omit to
    /// infer from the upstream (Codex behaviour for a /backend-api/codex
    /// upstream, generic otherwise); omitting it on a later `put` returns
    /// the route to inference.
    #[arg(long, value_parser = ["generic", "openai-codex-responses"])]
    pub profile: Option<String>,

    #[command(flatten)]
    pub broker: BrokerArgs,
}

/// Brokered routes phase 3 — make the route an account broker. The route's
/// own key (set with `set-key`) authenticates Locksmith to the broker;
/// agents select it with `agent set-credential --broker`.
#[derive(clap::Args, Debug, Default)]
pub struct BrokerArgs {
    /// The destination is an account broker.
    #[arg(long)]
    pub broker: bool,
    /// Header naming the calling agent (default X-Locksmith-Agent).
    #[arg(long, requires = "broker", conflicts_with = "no_identity_header")]
    pub identity_header: Option<String>,
    /// Do not name the calling agent to the broker.
    #[arg(long, requires = "broker")]
    pub no_identity_header: bool,
    /// Response header naming the serving account, recorded in audit.
    #[arg(long, requires = "broker")]
    pub attribution_header: Option<String>,
    /// Record a sha256 of the attribution value instead of the value.
    #[arg(long, requires = "attribution_header")]
    pub attribution_sensitive: bool,
    /// Health probe path (GET, sent with the broker key).
    #[arg(long, requires = "broker")]
    pub health_path: Option<String>,
    /// Status the health probe expects (default 200).
    #[arg(long, requires = "health_path")]
    pub health_status: Option<u16>,
    /// Seconds between health probes (default 30).
    #[arg(long, requires = "health_path")]
    pub health_interval: Option<u64>,
}

impl BrokerArgs {
    /// The `broker` body field, or `None` for a plain upstream route.
    pub fn to_spec(&self) -> Option<Value> {
        if !self.broker {
            return None;
        }
        let mut spec = serde_json::Map::new();
        if self.no_identity_header {
            spec.insert("identity_header".into(), Value::Null);
        } else if let Some(h) = &self.identity_header {
            spec.insert("identity_header".into(), json!(h));
        }
        if let Some(h) = &self.attribution_header {
            spec.insert(
                "attribution".into(),
                json!({ "header": h, "sensitive": self.attribution_sensitive }),
            );
        }
        if let Some(path) = &self.health_path {
            let mut health = json!({ "path": path });
            if let Some(s) = self.health_status {
                health["expect_status"] = json!(s);
            }
            if let Some(i) = self.health_interval {
                health["interval_seconds"] = json!(i);
            }
            spec.insert("health".into(), health);
        }
        Some(Value::Object(spec))
    }
}

/// Read one credential value from stdin, one trailing newline ignored,
/// never from argv. `None` when it breaks the daemon's rule (AGENT-328,
/// `valid_credential_value`): visible ASCII, at most 8 KiB, inner spaces or
/// tabs only when it is not sent as a bearer (AGENT-381).
pub(crate) fn read_credential_stdin(bearer: bool) -> Result<Option<String>, CliError> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::io::stdin().take(8194).read_to_end(&mut bytes)?;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    Ok(String::from_utf8(bytes)
        .ok()
        .filter(|v| agent_locksmith::registrations::validators::valid_credential_value(v, bearer)))
}

/// A route key or backend credential from stdin. The daemon knows whether
/// the route sends it in a header or as a bearer, so this allows the
/// header form and leaves the bearer rule to the daemon (400
/// `invalid_credential_value`).
pub(crate) fn read_secret_stdin() -> Result<String, CliError> {
    read_credential_stdin(false)?.ok_or_else(|| {
        CliError::Usage(
            "stdin must hold one value of at most 8 KiB: visible ASCII, inner spaces allowed"
                .into(),
        )
    })
}

/// Seal the route's own key from stdin (`PUT /{kind}/{name}/credential`).
pub async fn do_set_key(
    client: &CliClient,
    format: Format,
    kind: CliKind,
    name: &str,
    header: Option<String>,
) -> Result<(), CliError> {
    let token = CliClient::op_token()?;
    let mut body = json!({ "value": read_secret_stdin()? });
    if let Some(h) = header {
        body["header"] = json!(h);
    }
    let path = format!("/admin/operator/{}/{}/credential", kind.url_segment(), name);
    let resp: Value = client
        .json("PUT", &path, Auth::Operator(&token), Some(&body))
        .await?;
    print(&resp, format);
    Ok(())
}

/// One rule of `tool request-policy` / `model request-policy`: `--allow`
/// and `--deny` take `'<METHODS> <PATH>'`, methods comma-separated
/// (AGENT-412, spec Choices C14). The daemon validates methods and path;
/// this only splits the two halves, so a malformed rule sends nothing.
fn parse_request_rule(s: &str) -> Result<Value, String> {
    let malformed = || format!("rule '{s}' must be '<METHODS> <PATH>' with exactly one space");
    let (methods, path) = s.split_once(' ').ok_or_else(malformed)?;
    if methods.is_empty() || path.is_empty() || path.contains(' ') {
        return Err(malformed());
    }
    let methods: Vec<&str> = methods.split(',').collect();
    Ok(json!({ "methods": methods, "path": path }))
}

/// `tool request-policy` / `model request-policy` options: exactly one of
/// `--allow` (with optional `--deny`), `--show` or `--clear`.
#[derive(Args, Debug)]
#[command(group(
    clap::ArgGroup::new("mode")
        .required(true)
        .multiple(false)
        .args(["allow", "show", "clear"])
))]
pub struct RequestPolicyOpts {
    /// Set: allow requests matching a '<METHODS> <PATH>' rule (repeat).
    /// Replaces the whole policy. METHODS is a comma-separated list of GET,
    /// HEAD, POST, PUT, PATCH, DELETE, OPTIONS or *; PATH is literal
    /// segments, * for one segment and a final ** for the rest.
    #[arg(long, value_name = "RULE", value_parser = parse_request_rule)]
    pub allow: Vec<Value>,
    /// With --allow: refuse requests matching a '<METHODS> <PATH>' rule
    /// even when an allow rule matches (repeat).
    #[arg(
        long,
        value_name = "RULE",
        value_parser = parse_request_rule,
        requires = "allow",
        conflicts_with_all = ["show", "clear"]
    )]
    pub deny: Vec<Value>,
    /// Show the route's current policy.
    #[arg(long)]
    pub show: bool,
    /// Remove the policy, so the route is unrestricted again.
    #[arg(long)]
    pub clear: bool,
}

/// `PUT` (set), `GET` (`--show`) or `DELETE` (`--clear`)
/// `/admin/operator/{tools,models}/{name}/request-policy`.
pub async fn do_request_policy(
    client: &CliClient,
    format: Format,
    kind: CliKind,
    name: &str,
    opts: RequestPolicyOpts,
) -> Result<(), CliError> {
    let token = CliClient::op_token()?;
    let path = format!(
        "/admin/operator/{}/{}/request-policy",
        kind.url_segment(),
        name
    );
    let body = json!({ "allow": opts.allow, "deny": opts.deny });
    let (method, body) = if opts.show {
        ("GET", None)
    } else if opts.clear {
        ("DELETE", None)
    } else {
        ("PUT", Some(&body))
    };
    let resp: Value = client
        .json(method, &path, Auth::Operator(&token), body)
        .await?;
    print(&resp, format);
    Ok(())
}

fn parse_metadata_kv(s: &str) -> Result<(String, String), String> {
    let (k, v) = s
        .split_once('=')
        .ok_or_else(|| format!("metadata must be key=value, got: {s}"))?;
    if k.is_empty() {
        return Err(format!("metadata key empty in: {s}"));
    }
    Ok((k.to_string(), v.to_string()))
}

pub(crate) fn read_upstream_ca_file(path: &std::path::Path) -> Result<String, CliError> {
    let unreadable = || CliError::Usage("unable to read upstream CA file".into());
    if path.as_os_str() == "-" {
        let mut pem = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut pem).map_err(|_| unreadable())?;
        return Ok(pem);
    }
    std::fs::read_to_string(path).map_err(|_| unreadable())
}

fn read_metadata_file(path: &std::path::Path) -> Result<Value, CliError> {
    let contents =
        std::fs::read(path).map_err(|_| CliError::Usage("unable to read metadata file".into()))?;
    serde_json::from_slice(&contents)
        .map_err(|_| CliError::Usage("metadata file must contain valid JSON".into()))
}

/// Parse an `--auth <spec>` string into the JSON shape expected by the
/// admin endpoint's PUT body. Returns `None` when the operator omitted
/// `--auth` entirely; the server then applies the per-kind defaults
/// (kind=infra → AuthSpec::None; kind=tool → 400 auth_required;
/// kind=model → 400 auth_required).
pub fn parse_auth_spec(spec: Option<&str>) -> Result<Option<Value>, CliError> {
    let Some(s) = spec else { return Ok(None) };
    let s = s.trim();
    if s == "none" {
        return Ok(Some(json!({ "kind": "none" })));
    }
    if let Some(rest) = s.strip_prefix("bearer=") {
        if rest.is_empty() {
            return Err(CliError::Usage(format!(
                "--auth bearer=<ENV_VAR>: missing env var name in: {s}"
            )));
        }
        return Ok(Some(json!({ "kind": "bearer", "env_var": rest })));
    }
    if let Some(rest) = s.strip_prefix("header:") {
        let (header, env_var) = rest.split_once('=').ok_or_else(|| {
            CliError::Usage(format!(
                "--auth header:<NAME>=<ENV_VAR>: missing '=' in: {s}"
            ))
        })?;
        if header.is_empty() || env_var.is_empty() {
            return Err(CliError::Usage(format!(
                "--auth header:<NAME>=<ENV_VAR>: name and env-var must be non-empty in: {s}"
            )));
        }
        return Ok(Some(json!({
            "kind": "header",
            "header": header,
            "env_var": env_var
        })));
    }
    Err(CliError::Usage(format!(
        "--auth must be one of: none | bearer=<ENV_VAR> | header:<NAME>=<ENV_VAR>; got: {s}"
    )))
}

// ─── Dispatch helpers ──────────────────────────────────────────────────────

pub async fn do_list(client: &CliClient, format: Format, kind: CliKind) -> Result<(), CliError> {
    let token = CliClient::op_token()?;
    let path = format!("/admin/operator/{}", kind.url_segment());
    let resp: Value = client
        .json("GET", &path, Auth::Operator(&token), None)
        .await?;
    print(
        &resp[format!("{}s", kind.url_segment().trim_end_matches('s'))],
        format,
    );
    Ok(())
}

pub async fn do_get(
    client: &CliClient,
    format: Format,
    kind: CliKind,
    name: &str,
) -> Result<(), CliError> {
    let token = CliClient::op_token()?;
    let path = format!("/admin/operator/{}/{}", kind.url_segment(), name);
    let resp: Value = client
        .json("GET", &path, Auth::Operator(&token), None)
        .await?;
    print(&resp, format);
    Ok(())
}

pub async fn do_put(
    client: &CliClient,
    format: Format,
    kind: CliKind,
    name: &str,
    opts: PutOpts,
) -> Result<(), CliError> {
    let token = CliClient::op_token()?;
    let auth = parse_auth_spec(opts.auth.as_deref())?;

    // Build request body from PutOpts. Fields the operator didn't set
    // are omitted so the server applies its defaults (egress=proxied,
    // body_limit=10MiB, etc.).
    let mut body = serde_json::Map::new();
    body.insert("upstream".into(), json!(opts.upstream));
    if let Some(protocol) = opts.protocol {
        body.insert("protocol".into(), json!(protocol));
    }
    if let Some(path) = opts.mcp_config_file {
        body.insert("mcp".into(), read_metadata_file(&path)?);
    }
    if let Some(d) = opts.description {
        body.insert("description".into(), json!(d));
    }
    if let Some(a) = auth {
        body.insert("auth".into(), a);
    }
    if let Some(e) = opts.egress {
        body.insert("egress".into(), json!(e));
    }
    if opts.timeout_request.is_some() || opts.timeout_idle.is_some() {
        let mut timeouts = serde_json::Map::new();
        if let Some(r) = opts.timeout_request {
            timeouts.insert("request_seconds".into(), json!(r));
        }
        if let Some(i) = opts.timeout_idle {
            timeouts.insert("idle_seconds".into(), json!(i));
        }
        body.insert("timeouts".into(), Value::Object(timeouts));
    }
    if let Some(bl) = opts.body_limit {
        body.insert("body_limit_bytes".into(), json!(bl));
    }
    if !opts.metadata.is_empty() {
        let mut md = serde_json::Map::new();
        for (k, v) in opts.metadata {
            md.insert(k, json!(v));
        }
        body.insert("metadata".into(), Value::Object(md));
    }
    if let Some(path) = opts.metadata_file {
        body.insert("metadata".into(), read_metadata_file(&path)?);
    }
    if let Some(profile) = opts.profile {
        body.insert("profile".into(), json!(profile));
    }
    if let Some(broker) = opts.broker.to_spec() {
        body.insert("broker".into(), broker);
    }
    if let Some(team) = opts.slack_team_id {
        let metadata = body.entry("metadata").or_insert_with(|| json!({}));
        let object = metadata
            .as_object_mut()
            .ok_or_else(|| CliError::Usage("metadata must be an object".into()))?;
        if object.contains_key("slack_team_id") {
            return Err(CliError::Usage("declare slack_team_id only once".into()));
        }
        object.insert("slack_team_id".into(), json!(team));
    }
    if let Some(path) = opts.upstream_ca_file {
        body.insert(
            "upstream_ca_pem".into(),
            json!(read_upstream_ca_file(&path)?),
        );
    }

    let path = format!("/admin/operator/{}/{}", kind.url_segment(), name);
    let body_value = Value::Object(body);
    let resp: Value = client
        .json("PUT", &path, Auth::Operator(&token), Some(&body_value))
        .await?;
    print(&resp, format);
    Ok(())
}

pub async fn do_delete(
    client: &CliClient,
    _format: Format,
    kind: CliKind,
    name: &str,
) -> Result<(), CliError> {
    let token = CliClient::op_token()?;
    let path = format!("/admin/operator/{}/{}", kind.url_segment(), name);
    client
        .unit("DELETE", &path, Auth::Operator(&token), None)
        .await?;
    Ok(())
}

pub async fn do_enable(
    client: &CliClient,
    _format: Format,
    kind: CliKind,
    name: &str,
) -> Result<(), CliError> {
    let token = CliClient::op_token()?;
    let path = format!("/admin/operator/{}/{}/enable", kind.url_segment(), name);
    client
        .unit("POST", &path, Auth::Operator(&token), None)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(clap::Parser)]
    struct PutCli {
        #[command(flatten)]
        opts: PutOpts,
    }

    #[test]
    fn broker_flags_build_the_spec() {
        use clap::Parser;
        let base = ["t", "--upstream", "https://b.example"];
        let plain = PutCli::try_parse_from(base).unwrap();
        assert_eq!(plain.opts.broker.to_spec(), None);
        let full = PutCli::try_parse_from(base.iter().chain(&[
            "--broker",
            "--attribution-header",
            "x-account-label",
            "--attribution-sensitive",
            "--health-path",
            "/healthz",
            "--health-interval",
            "60",
        ]))
        .unwrap();
        assert_eq!(
            full.opts.broker.to_spec(),
            Some(json!({
                "attribution": { "header": "x-account-label", "sensitive": true },
                "health": { "path": "/healthz", "interval_seconds": 60 },
            }))
        );
        let off = PutCli::try_parse_from(base.iter().chain(&["--broker", "--no-identity-header"]))
            .unwrap();
        assert_eq!(
            off.opts.broker.to_spec(),
            Some(json!({ "identity_header": null }))
        );
        assert!(
            PutCli::try_parse_from(base.iter().chain(&["--health-path", "/h"])).is_err(),
            "broker flags need --broker"
        );
    }

    #[test]
    fn profile_flag_accepts_known_values_and_rejects_others() {
        use clap::Parser;
        let base = ["put", "--upstream", "http://x", "--auth", "none"];
        let got =
            PutCli::try_parse_from(base.iter().chain(&["--profile", "openai-codex-responses"]))
                .unwrap();
        assert_eq!(got.opts.profile.as_deref(), Some("openai-codex-responses"));
        assert_eq!(PutCli::try_parse_from(base).unwrap().opts.profile, None);
        assert!(
            PutCli::try_parse_from(base.iter().chain(&["--profile", "anthropic-messages"]))
                .is_err()
        );
    }

    #[test]
    fn upstream_ca_file_reads_pem_or_reports_usage() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("ca.pem");
        std::fs::write(&path, "-----BEGIN CERTIFICATE-----\n").unwrap();
        assert!(
            read_upstream_ca_file(&path)
                .unwrap()
                .starts_with("-----BEGIN")
        );
        assert!(matches!(
            read_upstream_ca_file(&dir.path().join("missing.pem")),
            Err(CliError::Usage(_))
        ));
    }

    // ─── TS-143 / TS-144: --auth parser ────────────────────────────────────

    #[test]
    fn ts143_parse_auth_none() {
        let v = parse_auth_spec(Some("none")).unwrap().unwrap();
        assert_eq!(v, json!({ "kind": "none" }));
    }

    #[test]
    fn ts143_parse_auth_bearer() {
        let v = parse_auth_spec(Some("bearer=OPENAI_API_KEY"))
            .unwrap()
            .unwrap();
        assert_eq!(v, json!({ "kind": "bearer", "env_var": "OPENAI_API_KEY" }));
    }

    #[test]
    fn ts143_parse_auth_header() {
        let v = parse_auth_spec(Some("header:x-api-key=ANTHROPIC_API_KEY"))
            .unwrap()
            .unwrap();
        assert_eq!(
            v,
            json!({
                "kind": "header",
                "header": "x-api-key",
                "env_var": "ANTHROPIC_API_KEY"
            })
        );
    }

    #[test]
    fn ts143_parse_auth_omitted_returns_none() {
        let v = parse_auth_spec(None).unwrap();
        assert!(
            v.is_none(),
            "omitted --auth maps to None (server applies kind defaults)"
        );
    }

    #[test]
    fn ts143_parse_auth_rejects_garbage() {
        assert!(parse_auth_spec(Some("oauth=foo")).is_err());
        assert!(parse_auth_spec(Some("bearer=")).is_err());
        assert!(parse_auth_spec(Some("header:=KEY")).is_err());
        assert!(parse_auth_spec(Some("header:NAME=")).is_err());
        assert!(parse_auth_spec(Some("")).is_err());
    }

    #[test]
    fn ts144_parse_metadata_kv() {
        let (k, v) = parse_metadata_kv("modality=text").unwrap();
        assert_eq!(k, "modality");
        assert_eq!(v, "text");

        // Empty value allowed (operator can clear a default).
        let (k, v) = parse_metadata_kv("flag=").unwrap();
        assert_eq!(k, "flag");
        assert_eq!(v, "");

        // Empty key rejected.
        assert!(parse_metadata_kv("=value").is_err());
        assert!(parse_metadata_kv("no-equals").is_err());
    }

    #[test]
    fn ts140_url_segment_per_kind() {
        // Sanity: dispatch URL segment matches admin endpoint mount points.
        assert_eq!(CliKind::Tool.url_segment(), "tools");
        assert_eq!(CliKind::Model.url_segment(), "models");
        assert_eq!(CliKind::Infra.url_segment(), "infra");
    }
}
