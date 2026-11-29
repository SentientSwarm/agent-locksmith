//! Admission policy checks (AGENT-412 I-001). Every request policy that can
//! refuse an admitted request runs here, after the grant, activation and
//! binding checks and before any rate limit, credential or upstream work, and
//! refuses through one helper so each refusal writes the same shape of
//! security audit row and 403 envelope.
use super::*;
use crate::registrations::admission::HttpAdmission;

/// Run the admission policy checks for one admitted row, in order. `Ok(())`
/// means every policy allows the request.
pub(super) async fn check(
    state: &AppState,
    ctx: &RequestCtx,
    row: &HttpAdmission,
) -> Result<(), Box<Response>> {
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
