//! Route-level request policies (AGENT-412, spec Choices C4, C5, C7, C25).
//!
//! A policy is operator data: `allow` and `deny` lists of `{methods, path}`
//! rules. It is validated by a bounded parser at write ([`RequestPolicy::validate`])
//! and re-validated at read, failing closed. A request passes only when its
//! method and canonical path match at least one `allow` rule and no `deny`
//! rule (deny wins, as in ADR-0001's binding method policy).
//!
//! The pattern language is deliberately small: absolute paths of literal
//! segments (RFC 3986 unreserved characters only, never `.` or `..`), `*`
//! for exactly one whole non-empty segment, and `**` as the last segment for
//! zero or more remaining segments. No pattern crates, no partial wildcards.
//!
//! Matching reads the raw request path after `/api/<route>` (still
//! percent-encoded). Anything that isn't already canonical (`%`, empty, `.`
//! or `..` segments, a trailing slash, the route root) is refused rather than
//! normalized, so an encoded alias can't slip past a deny rule (C5).
use serde::{Deserialize, Serialize};

/// Allow and deny together hold at most this many rules (C4).
pub const MAX_RULES: usize = 64;
/// A rule path is at most this many bytes (C4).
pub const MAX_PATH_BYTES: usize = 512;
/// A rule path has at most this many segments (C4).
pub const MAX_PATH_SEGMENTS: usize = 32;
/// The methods a rule may name; `*` stands for all of them.
pub const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestPolicy {
    pub allow: Vec<Rule>,
    #[serde(default)]
    pub deny: Vec<Rule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub methods: Vec<String>,
    pub path: String,
}

/// Why a request was refused. `as_str` is the audit `details.reason` (C8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The request matched a `deny` rule.
    DeniedByRule,
    /// The request matched no `allow` rule.
    NotAllowed,
    /// The raw path is not canonical (or is the route root).
    PathNotCanonical,
    /// The request carried a method-override header (C6); checked by the
    /// proxy before the matcher runs.
    MethodOverrideHeader,
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::DeniedByRule => "denied_by_rule",
            Refusal::NotAllowed => "not_allowed",
            Refusal::PathNotCanonical => "path_not_canonical",
            Refusal::MethodOverrideHeader => "method_override_header",
        }
    }
}

fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// A literal segment: non-empty unreserved characters, never `.` or `..`.
fn literal(segment: &str) -> bool {
    !segment.is_empty() && segment != "." && segment != ".." && segment.bytes().all(unreserved)
}

impl Rule {
    fn validate(&self) -> bool {
        self.methods_valid() && self.path_valid()
    }

    fn methods_valid(&self) -> bool {
        if self.methods.len() == 1 && self.methods[0] == "*" {
            return true;
        }
        !self.methods.is_empty()
            && self.methods.len() <= METHODS.len()
            && self.methods.iter().all(|m| METHODS.contains(&m.as_str()))
            && self
                .methods
                .iter()
                .enumerate()
                .all(|(i, m)| !self.methods[..i].contains(m))
    }

    fn path_valid(&self) -> bool {
        let Some(rest) = self.path.strip_prefix('/') else {
            return false;
        };
        if self.path.len() > MAX_PATH_BYTES {
            return false;
        }
        let segments: Vec<&str> = rest.split('/').collect();
        let last = segments.len() - 1;
        segments.len() <= MAX_PATH_SEGMENTS
            && segments
                .iter()
                .enumerate()
                .all(|(i, s)| *s == "*" || (*s == "**" && i == last) || literal(s))
    }

    fn matches(&self, method: &str, segments: &[&str]) -> bool {
        let method_ok = self.methods.iter().any(|m| m == "*" || m == method);
        method_ok
            && self
                .path
                .strip_prefix('/')
                .is_some_and(|pattern| pattern_matches(pattern, segments))
    }
}

/// Match pattern segments (already validated) against request segments.
fn pattern_matches(pattern: &str, segments: &[&str]) -> bool {
    let mut rest = segments;
    for p in pattern.split('/') {
        match p {
            "**" => return true,
            "*" => match rest.split_first() {
                Some((_, tail)) => rest = tail,
                None => return false,
            },
            literal => match rest.split_first() {
                Some((s, tail)) if *s == literal => rest = tail,
                _ => return false,
            },
        }
    }
    rest.is_empty()
}

/// Split a raw request path into canonical segments, or `None` when it is
/// the route root or not canonical (C5): it must start with `/`, and every
/// segment must be a literal (so no `%`, no empty, `.` or `..` segment and
/// no trailing slash).
fn canonical_segments(raw_path: &str) -> Option<Vec<&str>> {
    let rest = raw_path.strip_prefix('/')?;
    let segments: Vec<&str> = rest.split('/').collect();
    segments.iter().all(|s| literal(s)).then_some(segments)
}

impl RequestPolicy {
    /// The write-time (and read-time) bound check (C4, C7).
    pub fn validate(&self) -> bool {
        !self.allow.is_empty()
            && self.allow.len() + self.deny.len() <= MAX_RULES
            && self.allow.iter().chain(&self.deny).all(Rule::validate)
    }

    /// Decide a request. `raw_path` is the path after `/api/<route>`, still
    /// percent-encoded (`""` or `"/"` for the route root, which never
    /// matches). Deny wins over allow (C25).
    pub fn check(&self, method: &str, raw_path: &str) -> Result<(), Refusal> {
        let segments = canonical_segments(raw_path).ok_or(Refusal::PathNotCanonical)?;
        if !METHODS.contains(&method) {
            return Err(Refusal::NotAllowed);
        }
        if self.deny.iter().any(|r| r.matches(method, &segments)) {
            return Err(Refusal::DeniedByRule);
        }
        if self.allow.iter().any(|r| r.matches(method, &segments)) {
            Ok(())
        } else {
            Err(Refusal::NotAllowed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(methods: &[&str], path: &str) -> Rule {
        Rule {
            methods: methods.iter().map(|m| m.to_string()).collect(),
            path: path.to_string(),
        }
    }

    fn allow_only(r: Rule) -> RequestPolicy {
        RequestPolicy {
            allow: vec![r],
            deny: vec![],
        }
    }

    const C16: [&str; 6] = [
        "/repos/<org>/*/commits/*/check-runs",
        "/repos/<org>/*/commits/*/check-suites",
        "/repos/<org>/*/check-runs/*",
        "/repos/<org>/*/check-runs/*/annotations",
        "/repos/<org>/*/check-suites/*",
        "/repos/<org>/*/check-suites/*/check-runs",
    ];

    fn c27() -> RequestPolicy {
        RequestPolicy {
            allow: vec![rule(&["*"], "/**")],
            deny: vec![
                rule(&["DELETE"], "/**"),
                rule(&["PATCH"], "/repos/*/*"),
                rule(&["POST"], "/repos/*/*/transfer"),
                rule(&["*"], "/repos/*/*/hooks/**"),
                rule(&["*"], "/repos/*/*/keys/**"),
                rule(&["*"], "/repos/*/*/collaborators/**"),
                rule(&["*"], "/repos/*/*/actions/secrets/**"),
                rule(
                    &["PUT", "POST", "PATCH", "DELETE"],
                    "/repos/*/*/branches/**",
                ),
                rule(&["*"], "/repos/*/*/rulesets/**"),
                rule(&["PUT", "POST", "PATCH", "DELETE"], "/orgs/**"),
            ],
        }
    }

    #[test]
    fn validate_refuses_out_of_bounds_policies() {
        let ok = rule(&["GET"], "/repos/x");
        let too_many = RequestPolicy {
            allow: vec![ok.clone(); 33],
            deny: vec![ok.clone(); 32],
        };
        assert_eq!(too_many.allow.len() + too_many.deny.len(), 65);
        let long_path = format!("/{}", "a".repeat(512));
        assert_eq!(long_path.len(), 513);
        let deep_path = "/a".repeat(33);
        let cases: Vec<(&str, RequestPolicy)> = vec![
            (
                "empty allow",
                RequestPolicy {
                    allow: vec![],
                    deny: vec![ok.clone()],
                },
            ),
            ("65 rules", too_many),
            ("lower-case get", allow_only(rule(&["get"], "/repos/x"))),
            ("TRACE", allow_only(rule(&["TRACE"], "/repos/x"))),
            ("* with GET", allow_only(rule(&["*", "GET"], "/repos/x"))),
            ("no methods", allow_only(rule(&[], "/repos/x"))),
            ("duplicate", allow_only(rule(&["GET", "GET"], "/repos/x"))),
            ("relative", allow_only(rule(&["GET"], "repos/x"))),
            ("empty segment", allow_only(rule(&["GET"], "/repos//x"))),
            ("trailing slash", allow_only(rule(&["GET"], "/repos/x/"))),
            ("root", allow_only(rule(&["GET"], "/"))),
            ("dot", allow_only(rule(&["GET"], "/repos/./x"))),
            ("dot dot", allow_only(rule(&["GET"], "/repos/../x"))),
            ("partial wildcard", allow_only(rule(&["GET"], "/repos/x*"))),
            ("mid **", allow_only(rule(&["GET"], "/repos/**/x"))),
            ("percent", allow_only(rule(&["GET"], "/repos/%2e"))),
            ("space", allow_only(rule(&["GET"], "/repos/a b"))),
            ("513 bytes", allow_only(rule(&["GET"], &long_path))),
            ("33 segments", allow_only(rule(&["GET"], &deep_path))),
            (
                "bad deny",
                RequestPolicy {
                    allow: vec![ok.clone()],
                    deny: vec![rule(&["GET"], "/repos/x/")],
                },
            ),
        ];
        for (name, policy) in cases {
            assert!(!policy.validate(), "{name} should be refused");
        }
        // Bounds are inclusive.
        let at_bounds = RequestPolicy {
            allow: vec![ok.clone(); 32],
            deny: vec![ok.clone(); 32],
        };
        assert!(at_bounds.validate());
        assert!(allow_only(rule(&["GET"], &format!("/{}", "a".repeat(511)))).validate());
        assert!(allow_only(rule(&["GET"], &"/a".repeat(32))).validate());
        assert!(allow_only(rule(&METHODS, "/repos/x")).validate());
    }

    #[test]
    fn validate_accepts_spec_examples() {
        let checks = RequestPolicy {
            allow: C16
                .iter()
                .map(|p| rule(&["GET", "HEAD"], &p.replace("<org>", "example-org")))
                .collect(),
            deny: vec![],
        };
        assert!(checks.validate());
        for r in checks.allow {
            assert!(allow_only(r.clone()).validate(), "{}", r.path);
        }
        let fenced = c27();
        assert!(fenced.validate());
        for r in fenced.allow.iter().chain(&fenced.deny) {
            assert!(allow_only(r.clone()).validate(), "{}", r.path);
        }
    }

    #[test]
    fn serde_denies_unknown_fields_and_defaults_deny() {
        let p: RequestPolicy =
            serde_json::from_str(r#"{"allow":[{"methods":["GET"],"path":"/x"}]}"#).unwrap();
        assert!(p.deny.is_empty());
        assert!(
            serde_json::from_str::<RequestPolicy>(
                r#"{"allow":[{"methods":["GET"],"path":"/x"}],"extra":1}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<RequestPolicy>(
                r#"{"allow":[{"methods":["GET"],"path":"/x","query":"a"}]}"#
            )
            .is_err()
        );
    }

    #[test]
    fn checks_route_allows_only_its_reads() {
        let p = allow_only(rule(
            &["GET", "HEAD"],
            "/repos/example-org/*/commits/*/check-runs",
        ));
        assert!(p.validate());
        let path = "/repos/example-org/demo/commits/0123abc/check-runs";
        assert_eq!(p.check("GET", path), Ok(()));
        assert_eq!(p.check("HEAD", path), Ok(()));
        for (method, path) in [
            ("POST", path),
            ("TRACE", path),
            ("GET", "/repos/other-org/demo/commits/0123abc/check-runs"),
            (
                "GET",
                "/repos/example-org/demo/commits/heads/main/check-runs",
            ),
            ("GET", "/repos/Example-Org/demo/commits/0123abc/check-runs"),
            ("GET", "/repos/example-org/demo/commits/0123abc"),
            (
                "GET",
                "/repos/example-org/demo/commits/0123abc/check-runs/1",
            ),
        ] {
            assert_eq!(
                p.check(method, path),
                Err(Refusal::NotAllowed),
                "{method} {path}"
            );
        }
        for path in [
            "/repos/example-org/demo%2Fx/commits/1/check-runs",
            "/repos/example-org/demo/commits/1/check-runs/",
            "/repos/example-org/./demo/commits/1/check-runs",
            "/repos/example-org/../demo/commits/1/check-runs",
            "/repos/example-org/demo/commits/%2e%2e/check-runs",
            "/repos/example-org/demo/commits/1/check-run%73",
            "/repos//demo",
            "",
            "/",
            "repos/example-org/demo/commits/1/check-runs",
            "/repos/example-org/demo\\x/commits/1/check-runs",
            "/repos/example-org/demo/commits/1/check-runs?x=1",
        ] {
            assert_eq!(
                p.check("GET", path),
                Err(Refusal::PathNotCanonical),
                "{path:?}"
            );
        }
    }

    #[test]
    fn deny_wins_and_double_star_is_a_suffix() {
        let p = RequestPolicy {
            allow: vec![rule(&["*"], "/**")],
            deny: vec![
                rule(&["DELETE"], "/**"),
                rule(&["*"], "/repos/*/*/hooks/**"),
            ],
        };
        assert!(p.validate());
        assert_eq!(p.check("GET", "/repos/o/r"), Ok(()));
        assert_eq!(p.check("POST", "/repos/o/r/pulls"), Ok(()));
        assert_eq!(p.check("DELETE", "/repos/o/r"), Err(Refusal::DeniedByRule));
        assert_eq!(
            p.check("GET", "/repos/o/r/hooks"),
            Err(Refusal::DeniedByRule)
        );
        assert_eq!(
            p.check("POST", "/repos/o/r/hooks/1/pings"),
            Err(Refusal::DeniedByRule)
        );
        // `*` never matches an empty segment, so `/repos/o/hooks` is not hooks.
        assert_eq!(p.check("GET", "/repos/o/hooks"), Ok(()));
        // `/**` does not match the route root.
        assert_eq!(p.check("GET", ""), Err(Refusal::PathNotCanonical));
        assert_eq!(p.check("GET", "/"), Err(Refusal::PathNotCanonical));
        // `*` methods are the seven named ones, not every method.
        assert_eq!(p.check("TRACE", "/repos/o/r"), Err(Refusal::NotAllowed));
    }

    #[test]
    fn fenced_example_keeps_branch_writes_out() {
        let p = c27();
        assert_eq!(p.check("GET", "/repos/o/r/pulls/1"), Ok(()));
        assert_eq!(p.check("POST", "/repos/o/r/pulls"), Ok(()));
        assert_eq!(
            p.check("GET", "/repos/o/r/branches/feature/x/protection"),
            Ok(())
        );
        for (method, path) in [
            ("PUT", "/repos/o/r/branches/feature/x/protection"),
            ("PATCH", "/repos/o/r"),
            ("POST", "/repos/o/r/transfer"),
            ("GET", "/repos/o/r/actions/secrets/public-key"),
            ("POST", "/orgs/o/repos"),
            ("DELETE", "/repos/o/r/issues/1/labels/bug"),
        ] {
            assert_eq!(
                p.check(method, path),
                Err(Refusal::DeniedByRule),
                "{method} {path}"
            );
        }
    }

    #[test]
    fn reasons_are_stable_wire_strings() {
        assert_eq!(Refusal::DeniedByRule.as_str(), "denied_by_rule");
        assert_eq!(Refusal::NotAllowed.as_str(), "not_allowed");
        assert_eq!(Refusal::PathNotCanonical.as_str(), "path_not_canonical");
        assert_eq!(
            Refusal::MethodOverrideHeader.as_str(),
            "method_override_header"
        );
    }
}
