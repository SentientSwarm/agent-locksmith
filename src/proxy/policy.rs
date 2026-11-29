//! Admission policy checks (AGENT-412 I-001). Every request policy that can
//! refuse an admitted request runs here, after the grant, activation and
//! binding checks and before any rate limit, credential or upstream work, and
//! refuses through one helper so each refusal writes the same shape of
//! security audit row and 403 envelope.
use super::*;
use crate::registrations::admission::HttpAdmission;
use crate::repo::route_policy::StoredRoutePolicy;
use crate::request_policy::{Refusal as RouteRefusal, RequestPolicy};

/// Run the admission policy checks for one admitted row, in order. `Ok(())`
/// means every policy allows the request.
pub(super) async fn check(
    state: &AppState,
    ctx: &RequestCtx,
    row: &HttpAdmission,
) -> Result<(), Box<Response>> {
    // AGENT-412: the route's request policy first (C9), so when a binding
    // method policy also exists the audit says which one refused.
    match row.request_policy.as_deref() {
        None => {}
        Some(StoredRoutePolicy::Invalid) => {
            return Err(Box::new(route_policy_invalid(state, ctx).await));
        }
        Some(StoredRoutePolicy::Valid(policy)) => {
            if let Err(reason) = route_check(policy, ctx, &row.registration.upstream) {
                return Err(Box::new(route_refused(state, ctx, reason).await));
            }
        }
    }
    if let Some(policy) = &row.method_policy {
        let prefix = format!("/api/{}/", ctx.tool_name);
        let method = ctx.request_path.strip_prefix(&prefix).unwrap_or("");
        if !policy.allows(method) {
            return Err(Box::new(
                refuse(
                    state,
                    ctx,
                    Refusal {
                        event: "method_policy_denied",
                        details: json!({"reason":"method_not_allowed"}),
                        code: "method_not_allowed",
                        message: "the binding's upstream method policy refuses this method",
                    },
                )
                .await,
            ));
        }
    }
    Ok(())
}

/// Judge a request against a route's request policy (spec Choices C4-C6):
/// method-override headers first, then the raw path after `/api/<route>`
/// (still percent-encoded) and the method through [`RequestPolicy::check`],
/// then the canonical-URL backstop on the URL the proxy would send.
fn route_check(
    policy: &RequestPolicy,
    ctx: &RequestCtx,
    upstream: &str,
) -> Result<(), RouteRefusal> {
    if ctx.method_override {
        return Err(RouteRefusal::MethodOverrideHeader);
    }
    // The route segment as the router matched it; a route name that only
    // matched after decoding leaves no raw path, which never matches.
    let raw = ctx
        .request_path
        .strip_prefix("/api/")
        .and_then(|rest| rest.strip_prefix(ctx.tool_name.as_str()))
        .filter(|rest| rest.is_empty() || rest.starts_with('/'))
        .unwrap_or("");
    policy.check(&ctx.method, raw)?;
    let url =
        upstream_urls::upstream_url(upstream, &ctx.path, &ctx.request_path, ctx.query.as_deref());
    if sends_exact_path(upstream, raw, &url) {
        Ok(())
    } else {
        Err(RouteRefusal::PathNotCanonical)
    }
}

/// C5 backstop: the URL reqwest will send has exactly the route base path
/// followed by the raw path the policy matched, so no decoding or dot
/// resolution between the matcher and the wire changes what was judged.
fn sends_exact_path(upstream: &str, raw: &str, url: &str) -> bool {
    let (Ok(base), Ok(url)) = (reqwest::Url::parse(upstream), reqwest::Url::parse(url)) else {
        return false;
    };
    url.origin() == base.origin()
        && url.path() == format!("{}{raw}", base.path().trim_end_matches('/'))
}

/// 403 `request_not_allowed` for a request outside the route's policy, with
/// its security audit row and an Info operational-log line (C8). Neither
/// carries the query string or any header.
async fn route_refused(state: &AppState, ctx: &RequestCtx, reason: RouteRefusal) -> Response {
    if let Some(log) = state.operational_log.as_ref() {
        log.emit(
            crate::repo::LogLevel::Info,
            crate::repo::LogComponent::Proxy,
            "request_policy_denied",
            "the route's request policy refused a request",
            Some(json!({
                "route": ctx.tool_name,
                "method": ctx.method,
                "reason": reason.as_str(),
            })),
        );
    }
    refuse(
        state,
        ctx,
        Refusal {
            event: "request_policy_denied",
            details: json!({ "reason": reason.as_str() }),
            code: "request_not_allowed",
            message: "the route's request policy does not allow this request",
        },
    )
    .await
}

/// A stored route policy that no longer parses or validates fails closed:
/// 503 `request_policy_invalid`, audit cause of the same name and an Error
/// operational-log line (C10). Nothing is sent upstream.
async fn route_policy_invalid(state: &AppState, ctx: &RequestCtx) -> Response {
    if let Some(log) = state.operational_log.as_ref() {
        log.emit(
            crate::repo::LogLevel::Error,
            crate::repo::LogComponent::Proxy,
            "request_policy_invalid",
            "the route's stored request policy is invalid; request failed 503",
            Some(json!({ "route": ctx.tool_name, "method": ctx.method })),
        );
    }
    let mut event = ctx.audit_event_base();
    event.status = Some(503);
    event.decision = Decision::Denied;
    event.details = Some(json!({ "cause": "request_policy_invalid" }));
    audit_record(&state.audit, event).await;
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({"error": {
            "type": "availability_error", "code": "request_policy_invalid",
            "message": "the route's stored request policy is invalid; ask the operator to set or clear it"
        }})),
    )
        .into_response()
}

/// What a policy refusal records and returns.
struct Refusal {
    event: &'static str,
    details: serde_json::Value,
    code: &'static str,
    message: &'static str,
}

/// Write the security audit row for a policy refusal and build its 403.
async fn refuse(state: &AppState, ctx: &RequestCtx, refusal: Refusal) -> Response {
    let mut event = ctx.audit_event_base();
    event.event_class = EventClass::Security;
    event.event = refusal.event.into();
    event.status = Some(403);
    event.decision = Decision::Denied;
    event.details = Some(refusal.details);
    audit_record(&state.audit, event).await;
    (
        StatusCode::FORBIDDEN,
        Json(json!({"error": {
            "type": "authorization_error", "code": refusal.code,
            "message": refusal.message
        }})),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::sends_exact_path;

    #[test]
    fn backstop_accepts_the_matched_path_under_the_base() {
        assert!(sends_exact_path(
            "https://api.github.com",
            "/repos/o/r",
            "https://api.github.com/repos/o/r"
        ));
        assert!(sends_exact_path(
            "https://api.github.com/",
            "/repos/o/r",
            "https://api.github.com/repos/o/r?per_page=1"
        ));
        assert!(sends_exact_path(
            "http://127.0.0.1:9/base/",
            "/x/y",
            "http://127.0.0.1:9/base/x/y"
        ));
    }

    #[test]
    fn backstop_refuses_any_other_path_or_origin() {
        // A decoded or resolved path differs from the raw one that matched.
        assert!(!sends_exact_path("https://h", "/a/b", "https://h/a/../b"));
        assert!(!sends_exact_path(
            "https://h",
            "/hooks",
            "https://h/hook%73"
        ));
        assert!(!sends_exact_path("https://h/v1", "/a", "https://h/a"));
        assert!(!sends_exact_path("https://h", "/a", "https://other/a"));
        assert!(!sends_exact_path("not a url", "/a", "https://h/a"));
    }
}
