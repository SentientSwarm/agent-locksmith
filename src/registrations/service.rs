//! AGENT-414 (spec C2) — the service a route fronts, which names the
//! service skill (`/skill/locksmith-<service>`) an agent should read.
//!
//! Shaped like [`RouteProfile`]: an explicit `metadata.service` wins;
//! otherwise an http route infers it from its upstream host (exact host,
//! ASCII case-insensitive, no explicit port) or, for codex, from the
//! route's effective profile. Native MCP routes never resolve. No column
//! and no migration: the value lives in registration metadata.

use serde_json::Value;

use super::{Protocol, RegistrationError, RouteProfile};

/// A built-in service with a service skill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    Codex,
    Github,
    Linear,
    Slack,
}

const INVALID: &str = "service must be one of codex, github, linear, slack, on an http route";

impl Service {
    pub const ALL: [Self; 4] = [Self::Codex, Self::Github, Self::Linear, Self::Slack];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Github => "github",
            Self::Linear => "linear",
            Self::Slack => "slack",
        }
    }

    /// Name of the embedded service skill (`GET /skill/<name>`).
    pub fn skill_name(self) -> &'static str {
        match self {
            Self::Codex => "locksmith-codex",
            Self::Github => "locksmith-github",
            Self::Linear => "locksmith-linear",
            Self::Slack => "locksmith-slack",
        }
    }

    /// Agent-facing path of the service skill.
    pub fn skill_path(self) -> String {
        format!("/skill/{}", self.skill_name())
    }

    /// Display name for headings (`## Service guide: GitHub`).
    pub fn title(self) -> &'static str {
        match self {
            Self::Codex => "Codex",
            Self::Github => "GitHub",
            Self::Linear => "Linear",
            Self::Slack => "Slack",
        }
    }

    /// The service named by its wire value (`as_str`), e.g. a discovery
    /// entry's `service` key.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }

    /// Host rule for http routes. `None` for any other host, a URL with an
    /// explicit non-default port, or a scheme other than http/https.
    fn infer_host(upstream: &str) -> Option<Self> {
        let url = reqwest::Url::parse(upstream).ok()?;
        if !matches!(url.scheme(), "http" | "https") || url.port().is_some() {
            return None;
        }
        // `Url` lowercases ASCII hosts; compare exactly, so near-miss hosts
        // (`api.github.com.example.net`, `xapi.linear.app`) never match.
        match url.host_str()? {
            "api.github.com" => Some(Self::Github),
            "slack.com" | "files.slack.com" => Some(Self::Slack),
            "api.linear.app" => Some(Self::Linear),
            _ => None,
        }
    }

    /// The service a route resolves to. An explicit `metadata.service`
    /// wins; a stored value outside the four (only possible on rows
    /// written before validation existed) resolves to `None` rather than
    /// falling back to inference.
    pub fn effective(
        metadata: &Value,
        upstream: &str,
        protocol: Protocol,
        profile: Option<RouteProfile>,
    ) -> Option<Self> {
        if protocol != Protocol::Http {
            return None;
        }
        if let Some(explicit) = metadata.as_object().and_then(|m| m.get("service")) {
            return explicit.as_str().and_then(Self::parse);
        }
        Self::infer_host(upstream).or_else(|| {
            RouteProfile::effective(profile, upstream)
                .is_codex()
                .then_some(Self::Codex)
        })
    }

    /// Write-time check (route PUT and seed load): `metadata.service`, when
    /// present, is one of the four values and the route is http.
    /// Wire: 400 `bad_request` / `invalid_metadata`.
    pub fn validate(metadata: Option<&Value>, protocol: Protocol) -> Result<(), RegistrationError> {
        let Some(value) = metadata
            .and_then(Value::as_object)
            .and_then(|m| m.get("service"))
        else {
            return Ok(());
        };
        if protocol == Protocol::Http && value.as_str().and_then(Self::parse).is_some() {
            Ok(())
        } else {
            Err(RegistrationError::InvalidMetadata(INVALID.into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn http(upstream: &str) -> Option<Service> {
        Service::effective(&json!({}), upstream, Protocol::Http, None)
    }

    #[test]
    fn infers_each_known_host() {
        assert_eq!(http("https://api.github.com"), Some(Service::Github));
        assert_eq!(http("https://API.GitHub.com/"), Some(Service::Github));
        assert_eq!(http("http://api.github.com/repos"), Some(Service::Github));
        assert_eq!(http("https://slack.com/api"), Some(Service::Slack));
        assert_eq!(http("https://files.slack.com"), Some(Service::Slack));
        assert_eq!(
            http("https://api.linear.app/graphql"),
            Some(Service::Linear)
        );
        assert_eq!(
            http("https://chatgpt.com/backend-api/codex"),
            Some(Service::Codex)
        );
    }

    #[test]
    fn codex_follows_the_effective_profile() {
        let md = json!({});
        assert_eq!(
            Service::effective(
                &md,
                "http://broker:1",
                Protocol::Http,
                Some(RouteProfile::OpenaiCodexResponses)
            ),
            Some(Service::Codex)
        );
        assert_eq!(
            Service::effective(
                &md,
                "https://chatgpt.com/backend-api/codex",
                Protocol::Http,
                Some(RouteProfile::Generic)
            ),
            None
        );
    }

    #[test]
    fn near_miss_hosts_resolve_to_none() {
        for u in [
            "https://api.github.com.example.net",
            "https://xapi.linear.app",
            "https://slack.com.evil.test",
            "https://github.com",
            "https://api.github.com:8443",
            "https://user@evil.test/api.github.com",
            "ftp://api.github.com",
            "not a url",
            "",
        ] {
            assert_eq!(http(u), None, "{u}");
        }
    }

    #[test]
    fn explicit_service_opts_in_and_wins() {
        assert_eq!(
            Service::effective(
                &json!({"service": "github"}),
                "https://github.internal.example/api/v3",
                Protocol::Http,
                None
            ),
            Some(Service::Github)
        );
        assert_eq!(
            Service::effective(
                &json!({"service": "linear"}),
                "https://api.github.com",
                Protocol::Http,
                None
            ),
            Some(Service::Linear)
        );
        // A pre-validation stored value never falls back to inference.
        assert_eq!(
            Service::effective(
                &json!({"service": "gitlab"}),
                "https://api.github.com",
                Protocol::Http,
                None
            ),
            None
        );
    }

    #[test]
    fn native_routes_never_resolve() {
        for md in [json!({}), json!({"service": "github"})] {
            assert_eq!(
                Service::effective(
                    &md,
                    "https://api.github.com",
                    Protocol::McpStreamableHttp,
                    None
                ),
                None
            );
        }
    }

    #[test]
    fn validate_accepts_the_four_on_http_only() {
        for s in Service::ALL {
            assert!(
                Service::validate(Some(&json!({"service": s.as_str()})), Protocol::Http).is_ok()
            );
            assert!(
                Service::validate(
                    Some(&json!({"service": s.as_str()})),
                    Protocol::McpStreamableHttp
                )
                .is_err()
            );
        }
        for bad in [
            json!({"service": "gitlab"}),
            json!({"service": "GitHub"}),
            json!({"service": ""}),
            json!({"service": 1}),
            json!({"service": null}),
        ] {
            assert!(
                matches!(
                    Service::validate(Some(&bad), Protocol::Http),
                    Err(RegistrationError::InvalidMetadata(_))
                ),
                "{bad}"
            );
        }
        assert!(Service::validate(None, Protocol::McpStreamableHttp).is_ok());
        assert!(Service::validate(Some(&json!({"provider": "x"})), Protocol::Http).is_ok());
        assert!(Service::validate(Some(&json!([1, 2])), Protocol::Http).is_ok());
    }

    #[test]
    fn skill_names_match_embedded_skill_dirs() {
        assert_eq!(Service::Github.skill_path(), "/skill/locksmith-github");
        assert_eq!(Service::Codex.skill_name(), "locksmith-codex");
    }
}
