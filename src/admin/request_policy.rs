//! Operator-only live route request policy writes (AGENT-412, spec Choices
//! C15): `PUT`, `GET` and `DELETE /admin/operator/{tools,models}/{name}/
//! request-policy`.
//!
//! The policy is stored in `route_request_policies` through
//! [`RoutePolicyRepository`], whose `BEGIN IMMEDIATE` re-check of the route
//! is the authority for "is this an HTTP tool or model route". The handler
//! looks the route up first only to answer 404 `unknown_name` and 409
//! `wrong_kind` (a model under `/tools`, an infra row under either) in the
//! same order as the other per-kind registration routes.
//!
//! Every PUT and DELETE that finds the route writes one operator audit row,
//! `event=request_policy_changed`, `tool=<route>`, `details.request_policy`
//! (the rules, or `null` on clear): `allowed` on success, `denied` with
//! `details.code` on a refusal. Rules are method and path patterns, never
//! credential values, so they are safe to audit.
use super::uds::UdsState;
use crate::{
    auth_v2::OperatorIdentity,
    registrations::{Kind, Protocol, RegistrationError},
    repo::audit::{AuditEvent, Decision, EventClass},
    repo::{RoutePolicyError, RoutePolicyRepository, StoredRoutePolicy},
    request_policy::RequestPolicy,
};
use axum::{
    Extension, Json,
    body::Bytes,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};

/// One §4.7.9 error envelope. `fill_error_type` would infer `type` from
/// the status, but setting it here keeps the code and type together.
fn refuse(status: StatusCode, type_: &str, code: &str, message: &str) -> Response {
    (
        status,
        Json(json!({ "error": { "message": message, "type": type_, "code": code } })),
    )
        .into_response()
}

fn invalid_policy() -> Response {
    refuse(
        StatusCode::BAD_REQUEST,
        "bad_request",
        "invalid_request_policy",
        "allow needs 1-64 rules (with deny); each rule names 1-7 of GET, HEAD, POST, PUT, \
         PATCH, DELETE, OPTIONS or *, and an absolute path of unreserved literal segments, \
         * and a final **",
    )
}

/// A refusal and its `error.code`, so the audit row names what the wire said.
type Refused = (Response, &'static str);

fn error_response(route: &str, e: &RoutePolicyError) -> Refused {
    match e {
        RoutePolicyError::UnknownName => (
            crate::registrations::api::unknown_name_response(route),
            "unknown_name",
        ),
        RoutePolicyError::Unsupported => (
            refuse(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "request_policy_unsupported",
                "request policies apply only to HTTP tool and model routes",
            ),
            "request_policy_unsupported",
        ),
        RoutePolicyError::InvalidPolicy => (invalid_policy(), "invalid_request_policy"),
        RoutePolicyError::Busy => (
            refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "availability_error",
                "database_busy",
                "the database is busy; nothing was written, retry",
            ),
            "database_busy",
        ),
        RoutePolicyError::Sqlx(_) => (
            refuse(
                StatusCode::INTERNAL_SERVER_ERROR,
                "auth_error",
                "internal_error",
                "internal error",
            ),
            "internal_error",
        ),
    }
}

/// The policy's wire form: the rules, `null` when none is stored. A stored
/// value that no longer validates is shown as `null` with
/// `request_policy_invalid: true`, so the operator can see why requests fail
/// closed (C10) and clear it.
fn shown(route: &str, stored: Option<StoredRoutePolicy>) -> Value {
    match stored {
        None => json!({ "registration": route, "request_policy": null }),
        Some(StoredRoutePolicy::Valid(p)) => json!({ "registration": route, "request_policy": p }),
        Some(StoredRoutePolicy::Invalid) => json!({
            "registration": route, "request_policy": null, "request_policy_invalid": true
        }),
    }
}

/// How [`lookup`] refused: before the route was found (not audited), or
/// after (audited as a denied write).
enum Miss {
    NotFound(Response),
    Found(Refused),
}

/// The route exists under this kind; returns it.
async fn lookup(
    state: &UdsState,
    kind: Kind,
    route: &str,
) -> Result<crate::registrations::Registration, Miss> {
    let unknown = || Miss::NotFound(crate::registrations::api::unknown_name_response(route));
    let Some(repo) = state.registrations.as_ref() else {
        return Err(unknown());
    };
    match repo.get(route).await {
        Ok(Some(r)) if r.kind == kind => Ok(r),
        Ok(Some(r)) => Err(Miss::Found((
            crate::registrations::api::registration_error_response(&RegistrationError::WrongKind {
                existing_kind: r.kind,
                requested_kind: kind,
            }),
            "wrong_kind",
        ))),
        Ok(None) => Err(unknown()),
        Err(e) => Err(Miss::NotFound(
            crate::registrations::api::registration_error_response(&e),
        )),
    }
}

fn policies(state: &UdsState) -> Option<RoutePolicyRepository> {
    state
        .registrations
        .as_ref()
        .map(|r| RoutePolicyRepository::new(r.pool.clone()))
}

async fn audit(
    state: &UdsState,
    op: &OperatorIdentity,
    route: &str,
    policy: Option<&RequestPolicy>,
    refused: Option<&str>,
) {
    let mut details = json!({ "request_policy": policy });
    if let Some(code) = refused {
        details["code"] = json!(code);
    }
    state
        .admin
        .audit_for_operator(
            op,
            AuditEvent {
                ts_ms: super::service::now_ms(),
                event_class: EventClass::Operator,
                event: "request_policy_changed".into(),
                tool: Some(route.to_string()),
                decision: if refused.is_none() {
                    Decision::Allowed
                } else {
                    Decision::Denied
                },
                details: Some(details),
                ..AuditEvent::default()
            },
        )
        .await;
}

/// Audit a refused write and hand back its response.
async fn denied(
    state: &UdsState,
    op: &OperatorIdentity,
    route: &str,
    policy: Option<&RequestPolicy>,
    (resp, code): Refused,
) -> Response {
    audit(state, op, route, policy, Some(code)).await;
    resp
}

async fn found(
    state: &UdsState,
    op: &OperatorIdentity,
    kind: Kind,
    route: &str,
) -> Option<Response> {
    match lookup(state, kind, route).await {
        Ok(_) => None,
        Err(Miss::NotFound(resp)) => Some(resp),
        Err(Miss::Found(refused)) => Some(denied(state, op, route, None, refused).await),
    }
}

async fn set(
    state: UdsState,
    op: OperatorIdentity,
    kind: Kind,
    route: String,
    body: Bytes,
) -> Response {
    if let Some(resp) = found(&state, &op, kind, &route).await {
        return resp;
    }
    // Any body that isn't exactly a policy (bad JSON, an unknown field, a
    // missing `allow`) is the same refusal as a policy that fails
    // validation: nothing is stored.
    let policy = match serde_json::from_slice::<RequestPolicy>(&body) {
        Ok(p) if p.validate() => p,
        _ => {
            let refused = (invalid_policy(), "invalid_request_policy");
            return denied(&state, &op, &route, None, refused).await;
        }
    };
    let Some(repo) = policies(&state) else {
        return crate::registrations::api::unknown_name_response(&route);
    };
    match repo.set(&route, &policy).await {
        Ok(()) => {
            audit(&state, &op, &route, Some(&policy), None).await;
            Json(json!({ "registration": route, "request_policy": policy })).into_response()
        }
        Err(e) => {
            denied(
                &state,
                &op,
                &route,
                Some(&policy),
                error_response(&route, &e),
            )
            .await
        }
    }
}

async fn clear(state: UdsState, op: OperatorIdentity, kind: Kind, route: String) -> Response {
    if let Some(resp) = found(&state, &op, kind, &route).await {
        return resp;
    }
    let Some(repo) = policies(&state) else {
        return crate::registrations::api::unknown_name_response(&route);
    };
    match repo.clear(&route).await {
        Ok(_) => {
            audit(&state, &op, &route, None, None).await;
            Json(json!({ "registration": route, "request_policy": null })).into_response()
        }
        Err(e) => denied(&state, &op, &route, None, error_response(&route, &e)).await,
    }
}

async fn show(state: UdsState, kind: Kind, route: String) -> Response {
    let reg = match lookup(&state, kind, &route).await {
        Ok(r) => r,
        Err(Miss::NotFound(resp)) | Err(Miss::Found((resp, _))) => return resp,
    };
    // GET reports a native route the way a write would, so "no policy" is
    // never shown for a route that can't hold one.
    if reg.protocol != Protocol::Http {
        return error_response(&route, &RoutePolicyError::Unsupported).0;
    }
    let Some(repo) = policies(&state) else {
        return crate::registrations::api::unknown_name_response(&route);
    };
    match repo.get(&route).await {
        Ok(stored) => Json(shown(&route, stored)).into_response(),
        Err(e) => error_response(&route, &e).0,
    }
}

pub(super) async fn put_tool(
    State(state): State<UdsState>,
    Extension(op): Extension<OperatorIdentity>,
    Path(route): Path<String>,
    body: Bytes,
) -> Response {
    set(state, op, Kind::Tool, route, body).await
}

pub(super) async fn put_model(
    State(state): State<UdsState>,
    Extension(op): Extension<OperatorIdentity>,
    Path(route): Path<String>,
    body: Bytes,
) -> Response {
    set(state, op, Kind::Model, route, body).await
}

pub(super) async fn get_tool(State(state): State<UdsState>, Path(route): Path<String>) -> Response {
    show(state, Kind::Tool, route).await
}

pub(super) async fn get_model(
    State(state): State<UdsState>,
    Path(route): Path<String>,
) -> Response {
    show(state, Kind::Model, route).await
}

pub(super) async fn delete_tool(
    State(state): State<UdsState>,
    Extension(op): Extension<OperatorIdentity>,
    Path(route): Path<String>,
) -> Response {
    clear(state, op, Kind::Tool, route).await
}

pub(super) async fn delete_model(
    State(state): State<UdsState>,
    Extension(op): Extension<OperatorIdentity>,
    Path(route): Path<String>,
) -> Response {
    clear(state, op, Kind::Model, route).await
}
