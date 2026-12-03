//! Admin Unix domain socket listener (T2.13).
//! C-2 (SPEC §4.2.4). Mode 0660, owner+group `locksmith` (configurable).
//! Two routers: /admin/agent/* (agent-self-service) and /admin/operator/*
//! (cross-cutting).

use crate::admin::AdminService;
use crate::admin::service::AdminError;
use crate::agent_listener::PeerCertDer;
use crate::auth_v2::{
    AgentAuthenticator, AuthError, BearerAuthenticator, OperatorAuthenticator, OperatorIdentity,
};
use crate::config::AuthMode;
use crate::mtls::MtlsValidator;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{any, get, post, put};
use axum::{Router, body::Body};
use serde::Deserialize;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::path::Path as FsPath;
use std::sync::Arc;
use tokio::net::UnixListener;
use tracing::{info, warn};

/// Per-listener mTLS context for the operator router (#83). When `None`
/// on a `UdsState`, the operator middleware enforces bearer-only auth
/// (M0..M5 default — UDS path always uses this). When `Some`, the
/// listener is admin HTTPS in mtls/both mode and the middleware extracts
/// the peer cert injected by `agent_listener::serve_mtls`.
#[derive(Clone)]
pub struct OperatorMtlsContext {
    pub auth_mode: AuthMode,
    pub validator: Arc<MtlsValidator>,
}

#[derive(Clone)]
pub struct UdsState {
    pub admin: Arc<AdminService>,
    /// Brokered routes phase 3 — last broker probe per route, shown on
    /// the registration and backend reads. Empty outside the daemon.
    pub broker_health: crate::registrations::broker_health::BrokerHealth,
    pub agent_auth: Arc<BearerAuthenticator>,
    pub operator_auth: Arc<OperatorAuthenticator>,
    /// `None` ⇒ bearer-only operator path (UDS always; HTTPS in M4
    /// `auth_mode=bearer` mode). `Some(ctx)` ⇒ admin HTTPS with mTLS.
    pub operator_mtls: Option<OperatorMtlsContext>,
    /// Phase E.3 — registrations repo for `/admin/operator/{tools,models,
    /// infra}/<name>` routes. `None` only in tests built without the
    /// admin substrate (AGENT-297); the registrations routes are then
    /// absent from the router entirely.
    pub registrations: Option<Arc<crate::registrations::RegistrationRepository>>,
    /// Phase E.6 — agent router's in-memory `Catalog` cache. Threaded
    /// through so admin write handlers refresh it after upsert/delete/
    /// enable. `None` keeps the route mounted but skips refresh; the
    /// proxy hot path then sees stale state until next daemon start.
    pub catalog: Option<Arc<arc_swap::ArcSwap<crate::registrations::Catalog>>>,
    /// Phase E.6 — agent router's `ResolvedCreds` map. Threaded through
    /// so admin write handlers can resolve any newly-referenced env
    /// vars after a registration's auth shape changes.
    pub resolved_creds: Option<Arc<arc_swap::ArcSwap<crate::secret::ResolvedCreds>>>,
    /// Phase F.4 — OAuth admin state. `None` for deployments that
    /// haven't set `LOCKSMITH_OAUTH_SEALING_KEY` (the daemon then
    /// boots without OAuth support; the routes below 404 cleanly).
    pub oauth: Option<crate::oauth::OauthAdminState>,
    /// Phase G — per-agent credential override repository. Threaded
    /// through so the admin endpoints
    /// `PUT /agents/{id}/credentials/{registration}` and friends can
    /// persist overrides. `None` only in tests built without the admin
    /// substrate (AGENT-297).
    pub agent_creds: Option<crate::repo::AgentCredentialRepository>,
    /// Phase J (ADR-0008) — credential-store sealing key. Threaded into
    /// the registrations admin router so the
    /// `PUT/DELETE /admin/operator/<kind>/<name>/credential` routes can
    /// seal operator-supplied values. `None` when
    /// `LOCKSMITH_CREDENTIAL_SEALING_KEY` is unset — the credential routes
    /// then 404 (the sealing-key gate).
    pub credential_sealing_key: Option<crate::secret::CredentialSealingKey>,
    /// Phase J (ADR-0008) — sealed `credential_secrets` store. `Some`
    /// only when `credential_sealing_key` is present.
    pub credential_secrets: Option<crate::repo::CredentialSecretsRepository>,
    /// Phase J / M2 (LOG-2) — operational-log emitter, threaded into the
    /// registrations admin router so registration create/update/delete
    /// records a `registry` operational-log event. `None` only in tests
    /// built without the operational-log substrate (AGENT-297).
    pub operational_log: Option<Arc<crate::operational_log_sink::OperationalLogEmitter>>,
    /// Phase J / M2 (LOG-3) — operational-log store, read by the
    /// `GET /admin/operator/logs` query route. `None` only in tests built
    /// without it (AGENT-297); the route then returns an empty result set.
    pub operational_log_store: Option<crate::repo::OperationalLogStore>,
    /// Phase J / M2 (CCS-8, T2.2) — `op://` resolver cache, shared with the
    /// proxy hot path. Admin writes that change which `op` references are
    /// in use (registration auth, per-agent overrides) resync it so the
    /// change takes effect without a restart. `None` outside the daemon.
    pub op_resolver: Option<Arc<crate::secret::OpResolver>>,
}

impl UdsState {
    /// Reconcile the `op://` resolver with the references now in use after
    /// a per-agent override mutation. No-op when the resolver or catalog
    /// isn't wired (non-daemon / test paths).
    pub(super) async fn resync_op_references(&self) {
        if let (Some(resolver), Some(catalog)) = (self.op_resolver.as_ref(), self.catalog.as_ref())
        {
            crate::secret::resync_op_references(resolver, catalog, self.agent_creds.as_ref()).await;
        }
    }
}

/// Build the Phase E registrations sub-router. Mounts at the operator
/// nest point (`/admin/operator`); routes look like
/// `/admin/operator/tools/<name>`, `/admin/operator/models/<name>`,
/// `/admin/operator/infra/<name>`, plus list endpoints and an
/// `enable` action to un-disable a previously-disabled seed row.
///
/// Phase E.6 — `catalog` and `resolved_creds` are optional refs into
/// the agent router's runtime state. When `Some`, admin writes refresh
/// both so the proxy hot path picks up changes without a daemon
/// restart. When `None` (a test router), admin writes
/// still hit the repo but no in-memory cache exists to invalidate.
fn build_registrations_admin_router(
    repo: Arc<crate::registrations::RegistrationRepository>,
    state: &UdsState,
) -> Router {
    use crate::registrations::api;
    let st = api::AdminRegistrationsState {
        credential_check_config: Some(Arc::clone(&state.admin.config_snapshot())),
        consent: state.oauth.as_ref().and_then(|o| o.consent.clone()),
        local_listener: Some(state.admin.local_listener()),
        repo,
        catalog: state.catalog.clone(),
        resolved_creds: state.resolved_creds.clone(),
        credential_sealing_key: state.credential_sealing_key.clone(),
        credential_secrets: state.credential_secrets.clone(),
        operational_log: state.operational_log.clone(),
        op_resolver: state.op_resolver.clone(),
        agent_creds: state.agent_creds.clone(),
        broker_health: state.broker_health.clone(),
    };
    Router::new()
        .route("/tools", get(api::op_list_tools))
        .route(
            "/tools/{name}",
            get(api::op_get_tool)
                .put(api::op_put_tool)
                .delete(api::op_delete_tool),
        )
        .route("/tools/{name}/enable", post(api::op_enable_tool))
        // Phase J (ADR-0008) — stored-credential set-value / clear.
        .route(
            "/tools/{name}/credential",
            put(api::op_put_tool_credential).delete(api::op_delete_tool_credential),
        )
        .route("/models", get(api::op_list_models))
        .route(
            "/models/{name}",
            get(api::op_get_model)
                .put(api::op_put_model)
                .delete(api::op_delete_model),
        )
        .route("/models/{name}/enable", post(api::op_enable_model))
        .route(
            "/models/{name}/credential",
            put(api::op_put_model_credential).delete(api::op_delete_model_credential),
        )
        .route("/infra", get(api::op_list_infra))
        .route(
            "/infra/{name}",
            get(api::op_get_infra)
                .put(api::op_put_infra)
                .delete(api::op_delete_infra),
        )
        .route("/infra/{name}/enable", post(api::op_enable_infra))
        .route(
            "/infra/{name}/credential",
            put(api::op_put_infra_credential).delete(api::op_delete_infra_credential),
        )
        .merge(crate::definitions::api::router())
        .with_state(st.clone())
        // Brokered routes phase 2 — route backends and switch.
        .merge(crate::registrations::backends_api::router(
            crate::registrations::backends_api::BackendsState {
                regs: st,
                admin: state.admin.clone(),
            },
        ))
}

/// Phase F.4 — OAuth admin sub-router. Mounts under operator nest.
/// Routes: `POST /oauth/<name>/bootstrap`, `GET /oauth/<name>`,
/// `DELETE /oauth/<name>`, `GET /oauth` (Phase G — list all sessions).
/// Only mounted when `LOCKSMITH_OAUTH_SEALING_KEY` is set
/// (`UdsState.oauth = Some(_)`).
fn build_oauth_admin_router(state: crate::oauth::OauthAdminState) -> Router {
    use crate::oauth::admin;
    let consent = state
        .consent
        .clone()
        .map(crate::oauth::consent::api::router)
        .unwrap_or_default();
    Router::new()
        .route("/oauth", get(admin::op_oauth_list))
        .route(
            "/oauth/{name}",
            get(admin::op_oauth_status).delete(admin::op_oauth_revoke),
        )
        .route("/oauth/{name}/bootstrap", post(admin::op_oauth_bootstrap))
        .route(
            "/oauth/{name}/device-login",
            post(admin::op_oauth_device_login_start),
        )
        .route(
            "/oauth/{name}/device-login/{attempt}",
            get(admin::op_oauth_device_login_poll),
        )
        .with_state(state)
        .merge(consent)
}

/// Build the admin router. Public for testing — production wiring uses
/// [`bind`] and [`serve`] below.
pub fn build_router(state: UdsState) -> Router {
    // Agent self-service routes that DO require an agent token.
    let agent_authed_routes = Router::new()
        .route("/status", get(handle_status))
        .route("/rotate", post(handle_rotate))
        .route("/deregister", post(handle_deregister))
        .route("/tools", get(handle_agent_tools))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            agent_auth_middleware,
        ));

    // /register is bootstrap-token-authed *inside* the handler (D-10);
    // no agent-auth middleware applies. Sits in its own router so it
    // doesn't inherit the agent-auth layer above.
    let agent_register_routes = Router::new().route("/register", any(handle_register));

    let agent_routes = Router::new()
        .merge(agent_authed_routes)
        .merge(agent_register_routes)
        .with_state(state.clone());

    let operator_existing = Router::new()
        .route("/agents", get(op_list_agents).post(op_create_agent))
        // Outside `/agents/{public_id}` so no agent name is shadowed.
        .route("/revoked-agents/prune", post(op_prune_revoked))
        .route(
            "/egress/policy",
            get(super::egress_policy::op_egress_policy),
        )
        // AGENT-266 — per-agent, per-route rate limits.
        .route("/rate-limits", get(super::rate_limits::op_list))
        .route(
            "/rate-limits/{route}",
            axum::routing::put(super::rate_limits::op_set).delete(super::rate_limits::op_delete),
        )
        .route(
            "/agents/{public_id}",
            get(op_get_agent).patch(op_modify_agent),
        )
        .route("/agents/{public_id}/revoke", post(op_revoke_agent))
        .route(
            "/agents/{public_id}/cert_identity",
            axum::routing::patch(op_set_agent_cert_identity),
        )
        // Phase G — per-agent credential overrides.
        .route(
            "/agents/{public_id}/credentials",
            get(op_list_agent_credentials),
        )
        .route(
            "/agents/{public_id}/credentials/{registration}",
            axum::routing::put(op_set_agent_credential).delete(op_unset_agent_credential),
        )
        // AGENT-412 (spec Choices C15) — route request policies. Operator
        // state, not the registrations sub-router's: the writes audit as the
        // operator, like the binding method policy above.
        .route(
            "/tools/{name}/request-policy",
            get(super::request_policy::get_tool)
                .put(super::request_policy::put_tool)
                .delete(super::request_policy::delete_tool),
        )
        .route(
            "/models/{name}/request-policy",
            get(super::request_policy::get_model)
                .put(super::request_policy::put_model)
                .delete(super::request_policy::delete_model),
        )
        .route(
            "/agents/{public_id}/credentials/{registration}/method-policy",
            axum::routing::put(super::method_policy::set).delete(super::method_policy::clear),
        )
        // Phase J / M2 (CCS-7) — set a STORED value on a per-agent
        // override: seal → insert → mint ref → write a stored_* override.
        .route(
            "/agents/{public_id}/credentials/{registration}/credential",
            axum::routing::put(op_set_agent_stored_credential),
        )
        .route(
            "/bootstrap_tokens",
            get(op_list_bootstrap).post(op_mint_bootstrap),
        )
        .route(
            "/bootstrap_tokens/{public_id}/revoke",
            post(op_revoke_bootstrap),
        )
        .route("/tools-legacy", get(op_list_tools))
        .route("/audit", get(op_query_audit))
        // Phase J / M2 (LOG-3) — operational-log query. Distinct route +
        // handler from `/audit`; reads the `operational_logs` table.
        .route("/logs", get(op_query_logs))
        // AGENT-477 — re-read `op://` references on demand.
        .route("/op/refresh", post(op_refresh_op_references))
        .with_state(state.clone());

    // Phase E.3 registrations sub-router (only mounted when the repo is
    // wired). Carries its own `AdminRegistrationsState`, merges in as a
    // `Router<()>` after `.with_state(...)`. The outer
    // `operator_auth_middleware` layer applies uniformly across both
    // sub-routers.
    let operator_with_registrations = match state.registrations.clone() {
        Some(repo) => operator_existing.merge(build_registrations_admin_router(repo, &state)),
        None => operator_existing,
    };
    let operator_with_registrations =
        operator_with_registrations.merge(crate::native_authority::api::router(state.clone()));
    let operator_routes = match state.oauth.clone() {
        Some(oauth_state) => {
            operator_with_registrations.merge(build_oauth_admin_router(oauth_state))
        }
        None => operator_with_registrations,
    }
    .layer(axum::middleware::from_fn_with_state(
        state.clone(),
        operator_auth_middleware,
    ));

    Router::new()
        .nest("/admin/agent", agent_routes)
        .nest("/admin/operator", operator_routes)
        .layer(axum::middleware::from_fn(
            crate::oauth::consent::api::protect_errors,
        ))
        .layer(axum::middleware::map_response(
            crate::admin::error_envelope::fill_error_type,
        ))
}

/// Bind a Unix domain socket at `path` with mode `0o660`. Removes a stale
/// socket file from a previous unclean shutdown if found. The daemon binds
/// before spawning [`serve`] so a bind failure fails startup immediately
/// instead of surfacing only at shutdown (AGENT-217).
pub fn bind(path: &FsPath) -> Result<UnixListener, std::io::Error> {
    if path.exists() {
        // Sanity check: it's a socket, no process is bound (best-effort).
        let meta = std::fs::metadata(path)?;
        if std::os::unix::fs::FileTypeExt::is_socket(&meta.file_type()) {
            std::fs::remove_file(path)?;
            warn!(path = %path.display(), "removed stale admin socket from prior run");
        }
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    info!(socket = %path.display(), "admin UDS listener bound");
    Ok(listener)
}

/// Serve the admin router on a socket returned by [`bind`] until
/// `shutdown` resolves.
pub async fn serve(
    listener: UnixListener,
    state: UdsState,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), std::io::Error> {
    let app = build_router(state);
    let make_service = app.into_make_service();
    axum::serve(listener, make_service)
        .with_graceful_shutdown(shutdown)
        .await
}

// ─── Middleware ────────────────────────────────────────────────────

async fn agent_auth_middleware(
    State(state): State<UdsState>,
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let header = match req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
    {
        Some(h) => h.to_string(),
        None => return error_response(AuthError::MissingCredential),
    };
    match state.agent_auth.authenticate_bearer(&header).await {
        Ok(identity) => {
            req.extensions_mut().insert(identity);
            next.run(req).await
        }
        Err(e) => error_response(e),
    }
}

async fn operator_auth_middleware(
    State(state): State<UdsState>,
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    // mTLS-bound operator path (#83 / T6.7 wire-side closure). Active
    // only when the listener was wired with an mtls context; the UDS
    // path leaves this as None and falls through to bearer-only.
    if let Some(mtls) = state.operator_mtls.clone() {
        let peer = req.extensions().get::<PeerCertDer>().cloned();
        let cert_der = peer.as_ref().and_then(|p| p.0.clone());
        match (mtls.auth_mode, cert_der) {
            (AuthMode::Mtls, None) => return error_response(AuthError::MissingCredential),
            (AuthMode::Mtls, Some(der)) | (AuthMode::Both, Some(der)) => {
                let identity = match mtls.validator.validate(&der) {
                    Ok(id) => id,
                    Err(e) => {
                        state.operator_auth.audit_certificate_failure(&e).await;
                        return error_response(AuthError::InvalidCredential);
                    }
                };
                match state
                    .operator_auth
                    .authenticate_cert_identity(&identity.value)
                    .await
                {
                    Ok(op) => {
                        req.extensions_mut().insert(op);
                        return next.run(req).await;
                    }
                    Err(e) => return error_response(e),
                }
            }
            // Both + no cert ⇒ fall through to bearer.
            (AuthMode::Both, None) => {}
            // Bearer is the listener-shape default; treated identically
            // to "no operator_mtls context" — fall through.
            (AuthMode::Bearer, _) => {}
        }
    }

    let header = match req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
    {
        Some(h) => h.to_string(),
        None => return error_response(AuthError::MissingCredential),
    };
    match state.operator_auth.authenticate_bearer(&header).await {
        Ok(identity) => {
            req.extensions_mut().insert(identity);
            next.run(req).await
        }
        Err(e) => error_response(e),
    }
}

fn error_response(e: AuthError) -> Response {
    let body = json!({
        "error": {
            "code": e.code(),
            "message": e.to_string(),
        }
    });
    let status = StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(body)).into_response()
}

pub(super) fn admin_err_response(e: AdminError) -> Response {
    let (status, code) = match &e {
        AdminError::InvalidBootstrap => (StatusCode::UNAUTHORIZED, "invalid_credential"),
        AdminError::AgentNameConflict => (StatusCode::CONFLICT, "agent_name_conflict"),
        AdminError::RotationInProgress => (StatusCode::CONFLICT, "rotation_in_progress"),
        AdminError::AgentNotFound => (StatusCode::NOT_FOUND, "agent_not_found"),
        AdminError::NotAuthorized => (StatusCode::FORBIDDEN, "forbidden"),
        AdminError::InvalidGrantTarget => (StatusCode::BAD_REQUEST, "grant_target_invalid"),
        AdminError::SlackWorkspaceSelectionUnsupported => (
            StatusCode::BAD_REQUEST,
            "slack_workspace_selection_unsupported",
        ),
        AdminError::Backend(_) => (StatusCode::INTERNAL_SERVER_ERROR, "backend_error"),
    };
    (
        status,
        Json(json!({
            "error": { "code": code, "message": e.to_string() }
        })),
    )
        .into_response()
}

// ─── Agent handlers ────────────────────────────────────────────────

async fn handle_register(
    State(state): State<UdsState>,
    Json(input): Json<crate::admin::service::RegisterInput>,
) -> Response {
    match state.admin.register_agent(input).await {
        Ok(out) => (StatusCode::OK, Json(out)).into_response(),
        Err(e) => admin_err_response(e),
    }
}

async fn handle_status(
    State(state): State<UdsState>,
    Extension(agent): Extension<crate::auth_v2::AgentIdentity>,
) -> Response {
    match state.admin.get_agent_status(&agent).await {
        Ok(out) => (StatusCode::OK, Json(out)).into_response(),
        Err(e) => admin_err_response(e),
    }
}

#[derive(Deserialize)]
struct RotateInput {
    current_secret: String,
}

async fn handle_rotate(
    State(state): State<UdsState>,
    Extension(agent): Extension<crate::auth_v2::AgentIdentity>,
    Json(input): Json<RotateInput>,
) -> Response {
    let secret = secrecy::SecretString::from(input.current_secret);
    match state.admin.rotate_agent(&agent, &secret).await {
        Ok(out) => (StatusCode::OK, Json(out)).into_response(),
        Err(e) => admin_err_response(e),
    }
}

async fn handle_deregister(
    State(state): State<UdsState>,
    Extension(agent): Extension<crate::auth_v2::AgentIdentity>,
) -> Response {
    match state.admin.deregister_agent(&agent).await {
        Ok(()) => {
            state.resync_op_references().await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => admin_err_response(e),
    }
}

async fn handle_agent_tools(
    State(state): State<UdsState>,
    Extension(agent): Extension<crate::auth_v2::AgentIdentity>,
) -> Response {
    match state.admin.list_tools_for_agent(&agent).await {
        Ok(tools) => (StatusCode::OK, Json(json!({ "tools": tools }))).into_response(),
        Err(e) => admin_err_response(e),
    }
}

// ─── Operator handlers ─────────────────────────────────────────────

#[derive(Deserialize, Default)]
struct ListAgentsQuery {
    #[serde(default)]
    include_revoked: bool,
}

async fn op_list_agents(
    State(state): State<UdsState>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<ListAgentsQuery>,
) -> Response {
    match state.admin.list_agents(&op, q.include_revoked).await {
        Ok(agents) => {
            let agents: Vec<_> = agents
                .into_iter()
                .map(|a| {
                    json!({
                        "public_id": a.public_id,
                        "name": a.name,
                        "description": a.description,
                        "tool_allowlist": a.tool_allowlist,
                        "tool_denylist": a.tool_denylist,
                        "registered_at": a.registered_at,
                        "last_used_at": a.last_used_at,
                        "expires_at": a.expires_at,
                        "grants_reviewed": a.grants_reviewed,
                        "revoked_at": a.revoked_at,
                        "cert_identity": a.cert_identity,
                    })
                })
                .collect();
            (StatusCode::OK, Json(json!({ "agents": agents }))).into_response()
        }
        Err(e) => admin_err_response(e),
    }
}

async fn op_get_agent(
    State(state): State<UdsState>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<String>,
) -> Response {
    match state.admin.get_agent(&op, &id).await {
        Ok(a) => (
            StatusCode::OK,
            Json(json!({
                "public_id": a.public_id,
                "name": a.name,
                "description": a.description,
                "tool_allowlist": a.tool_allowlist,
                "tool_denylist": a.tool_denylist,
                "registered_at": a.registered_at,
                "last_used_at": a.last_used_at,
                "expires_at": a.expires_at,
                "grants_reviewed": a.grants_reviewed,
                "revoked_at": a.revoked_at,
                "cert_identity": a.cert_identity,
            })),
        )
            .into_response(),
        Err(e) => admin_err_response(e),
    }
}

async fn op_create_agent(
    State(state): State<UdsState>,
    Extension(op): Extension<OperatorIdentity>,
    Json(input): Json<crate::admin::service::CreateAgentInput>,
) -> Response {
    match state.admin.create_agent_as_operator(&op, input).await {
        Ok(out) => (StatusCode::OK, Json(out)).into_response(),
        Err(e) => admin_err_response(e),
    }
}

async fn op_modify_agent(
    State(state): State<UdsState>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<String>,
    Json(input): Json<crate::admin::service::ModifyAgentInput>,
) -> Response {
    match state.admin.modify_agent(&op, &id, input).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => admin_err_response(e),
    }
}

async fn op_revoke_agent(
    State(state): State<UdsState>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<String>,
) -> Response {
    match state.admin.revoke_agent(&op, &id).await {
        Ok(()) => {
            // Its bindings are gone, so their `op://` references go too.
            state.resync_op_references().await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => admin_err_response(e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PruneRevokedInput {
    #[serde(default)]
    dry_run: bool,
}

/// `POST /admin/operator/revoked-agents/prune` (#157). The JSON body is
/// required, so a dry run sent without a JSON content type is refused
/// rather than run for real.
async fn op_prune_revoked(
    State(state): State<UdsState>,
    Extension(op): Extension<OperatorIdentity>,
    Json(body): Json<PruneRevokedInput>,
) -> Response {
    match state.admin.prune_revoked(&op, body.dry_run).await {
        Ok(v) => {
            if !body.dry_run {
                state.resync_op_references().await;
            }
            Json(v).into_response()
        }
        Err(e) => admin_err_response(e),
    }
}

#[derive(Deserialize)]
struct SetCertIdentityInput {
    /// `Some(s)` ⇒ bind cert_identity to `s`; `None` ⇒ clear (#79).
    #[serde(default)]
    cert_identity: Option<String>,
}

async fn op_set_agent_cert_identity(
    State(state): State<UdsState>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<String>,
    Json(input): Json<SetCertIdentityInput>,
) -> Response {
    match state
        .admin
        .set_agent_cert_identity(&op, &id, input.cert_identity)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => admin_err_response(e),
    }
}

async fn op_mint_bootstrap(
    State(state): State<UdsState>,
    Extension(op): Extension<OperatorIdentity>,
    Json(input): Json<crate::admin::service::MintBootstrapInput>,
) -> Response {
    match state.admin.mint_bootstrap_token(&op, input).await {
        Ok(out) => (StatusCode::OK, Json(out)).into_response(),
        Err(e) => admin_err_response(e),
    }
}

async fn op_list_bootstrap(
    State(state): State<UdsState>,
    Extension(op): Extension<OperatorIdentity>,
) -> Response {
    match state.admin.list_bootstrap_tokens(&op).await {
        Ok(tokens) => {
            let tokens: Vec<_> = tokens
                .into_iter()
                .map(|t| {
                    json!({
                        "public_id": t.public_id,
                        "scope": t.scope,
                        "created_by": t.created_by,
                        "created_at": t.created_at,
                        "expires_at": t.expires_at,
                        "used_at": t.used_at,
                        "used_by_agent_id": t.used_by_agent_id,
                        "revoked_at": t.revoked_at,
                        "grants_reviewed": t.grants_reviewed,
                    })
                })
                .collect();
            (StatusCode::OK, Json(json!({ "tokens": tokens }))).into_response()
        }
        Err(e) => admin_err_response(e),
    }
}

async fn op_revoke_bootstrap(
    State(state): State<UdsState>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<String>,
) -> Response {
    match state.admin.revoke_bootstrap_token(&op, &id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => admin_err_response(e),
    }
}

async fn op_list_tools(
    State(state): State<UdsState>,
    Extension(op): Extension<OperatorIdentity>,
) -> Response {
    match state.admin.list_tools_for_operator(&op).await {
        Ok(tools) => (StatusCode::OK, Json(json!({ "tools": tools }))).into_response(),
        Err(e) => admin_err_response(e),
    }
}

#[derive(Deserialize, Default)]
struct AuditQueryParams {
    since_ms: Option<i64>,
    until_ms: Option<i64>,
    agent: Option<String>,
    tool: Option<String>,
    event_class: Option<String>,
    decision: Option<String>,
    limit: Option<u32>,
    offset: Option<u32>,
}

async fn op_query_audit(
    State(state): State<UdsState>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<AuditQueryParams>,
) -> Response {
    use crate::repo::audit::{AuditFilter, AuditPage, Decision, EventClass};

    let event_class = match q.event_class.as_deref() {
        Some("proxy") => Some(EventClass::Proxy),
        Some("operator") => Some(EventClass::Operator),
        Some("security") => Some(EventClass::Security),
        Some(other) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": { "code": "invalid_event_class", "message": format!("unknown event_class: {other}") }
                })),
            )
                .into_response();
        }
        None => None,
    };
    let decision = match q.decision.as_deref() {
        Some("allowed") => Some(Decision::Allowed),
        Some("denied") => Some(Decision::Denied),
        Some("error") => Some(Decision::Error),
        Some(other) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": { "code": "invalid_decision", "message": format!("unknown decision: {other}") }
                })),
            )
                .into_response();
        }
        None => None,
    };
    let filter = AuditFilter {
        since_ms: q.since_ms,
        until_ms: q.until_ms,
        agent_public_id: q.agent,
        tool: q.tool,
        event_class,
        decision,
    };
    let page = AuditPage {
        limit: q.limit.unwrap_or(100),
        offset: q.offset.unwrap_or(0),
    };
    match state.admin.query_audit(&op, filter, page).await {
        Ok(rows) => {
            let rows: Vec<_> = rows
                .into_iter()
                .map(|e| {
                    json!({
                        "ts_ms": e.ts_ms,
                        "event_class": e.event_class.as_str(),
                        "event": e.event,
                        "agent_public_id": e.agent_public_id,
                        "agent_name": e.agent_name,
                        "operator_name": e.operator_name,
                        "tool": e.tool,
                        "upstream_host": e.upstream_host,
                        "method": e.method,
                        "path": e.path,
                        "status": e.status,
                        "latency_ms": e.latency_ms,
                        "decision": e.decision.as_str(),
                        "auth_method": e.auth_method,
                        "origin_ip": e.origin_ip,
                        "details": e.details,
                    })
                })
                .collect();
            (StatusCode::OK, Json(json!({ "events": rows }))).into_response()
        }
        Err(e) => admin_err_response(e),
    }
}

// ─── Phase J / M2 (LOG-3) — operational-log query ──────────────────────────

#[derive(Deserialize, Default)]
struct LogQueryParams {
    level: Option<String>,
    component: Option<String>,
    since_ms: Option<i64>,
    until_ms: Option<i64>,
    limit: Option<u32>,
    offset: Option<u32>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct OpRefreshBody {
    reference: Option<String>,
}

/// `POST /admin/operator/op/refresh` with an optional `{"reference": "op://…"}`
/// body. Re-reads that reference, or every reference in use, from `op` and
/// answers `{"results":[{"reference","status"}]}` — references and outcomes
/// only, never a value. A failed read keeps the cached value.
async fn op_refresh_op_references(
    State(state): State<UdsState>,
    Extension(_op): Extension<OperatorIdentity>,
    body: axum::body::Bytes,
) -> Response {
    use crate::secret::RefreshError;
    let err = |status: StatusCode, code: &str, message: &str| {
        (
            status,
            Json(json!({ "error": { "code": code, "message": message } })),
        )
            .into_response()
    };
    let req: OpRefreshBody = if body.iter().all(u8::is_ascii_whitespace) {
        OpRefreshBody::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(_) => {
                return err(
                    StatusCode::BAD_REQUEST,
                    "invalid_body",
                    "body must be {\"reference\": \"op://…\"} or empty",
                );
            }
        }
    };
    let (Some(resolver), Some(catalog)) = (state.op_resolver.as_ref(), state.catalog.as_ref())
    else {
        return err(
            StatusCode::NOT_FOUND,
            "op_not_configured",
            "no op resolver in this daemon",
        );
    };
    match crate::secret::refresh_op_references(
        resolver,
        catalog,
        state.agent_creds.as_ref(),
        req.reference.as_deref(),
    )
    .await
    {
        Ok(outcomes) => {
            let results: Vec<_> = outcomes
                .into_iter()
                .map(|(reference, o)| json!({ "reference": reference, "status": o.as_str() }))
                .collect();
            (StatusCode::OK, Json(json!({ "results": results }))).into_response()
        }
        Err(RefreshError::NotInUse) => err(
            StatusCode::NOT_FOUND,
            "reference_not_in_use",
            "no enabled registration or override uses that reference",
        ),
        Err(RefreshError::Backend) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "backend_error",
            "refresh failed",
        ),
    }
}

/// `GET /admin/operator/logs?level&component&since_ms&until_ms&limit&offset`
/// — query the operational-log stream. Distinct from `/audit`: separate
/// table, separate handler, `{"logs":[...]}` envelope. `400`s on an
/// invalid `level` or `component`, mirroring `/audit`'s
/// invalid_event_class / invalid_decision handling. When the store isn't
/// wired (a test router), returns an empty result set.
async fn op_query_logs(
    State(state): State<UdsState>,
    Extension(_op): Extension<OperatorIdentity>,
    Query(q): Query<LogQueryParams>,
) -> Response {
    use crate::repo::{LogComponent, LogFilter, LogLevel};

    let level = match q.level.as_deref() {
        Some(s) => match LogLevel::parse(s) {
            Some(l) => Some(l),
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": { "code": "invalid_level", "message": format!("unknown level: {s}") }
                    })),
                )
                    .into_response();
            }
        },
        None => None,
    };
    let component = match q.component.as_deref() {
        Some(s) => match LogComponent::parse(s) {
            Some(c) => Some(c),
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": { "code": "invalid_component", "message": format!("unknown component: {s}") }
                    })),
                )
                    .into_response();
            }
        },
        None => None,
    };

    let filter = LogFilter {
        level,
        component,
        since_ms: q.since_ms,
        until_ms: q.until_ms,
        limit: q.limit.unwrap_or(100),
        offset: q.offset.unwrap_or(0),
    };

    let Some(store) = state.operational_log_store.as_ref() else {
        // No operational-log substrate wired — empty result, not an error.
        return (StatusCode::OK, Json(json!({ "logs": [] }))).into_response();
    };
    match store.query(&filter).await {
        Ok(rows) => {
            let rows: Vec<_> = rows
                .into_iter()
                .map(|r| {
                    json!({
                        "id": r.id,
                        "ts_ms": r.ts_ms,
                        "level": r.level,
                        "component": r.component,
                        "event": r.event,
                        "message": r.message,
                        "fields": r.fields,
                    })
                })
                .collect();
            (StatusCode::OK, Json(json!({ "logs": rows }))).into_response()
        }
        Err(e) => admin_err_response(crate::admin::service::AdminError::Backend(e.to_string())),
    }
}

// ─── Phase G — per-agent credential overrides ──────────────────────────────

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SetCredentialBody {
    #[serde(default)]
    require_live_bearer: bool,
    /// Full AuthSpec JSON. Validated by serde via the AuthSpec
    /// `deny_unknown_fields` shape.
    auth_spec: crate::registrations::AuthSpec,
}

async fn op_set_agent_credential(
    State(state): State<UdsState>,
    Extension(op): Extension<OperatorIdentity>,
    Path((agent_id_or_name, registration)): Path<(String, String)>,
    Json(body): Json<SetCredentialBody>,
) -> Response {
    let Some(creds) = state.agent_creds.as_ref() else {
        return admin_err_response(crate::admin::service::AdminError::Backend(
            "agent_credential_overrides not wired".into(),
        ));
    };
    // An `op` override reference is resolved by `op read` on the next
    // resync — reject a malformed one up front, as registration writes do
    // (CCS-2).
    if matches!(
        body.auth_spec,
        crate::registrations::AuthSpec::ControlledOauth { .. }
    ) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":{"code":"selection_only","message":"use select-oauth"}})),
        )
            .into_response();
    }
    if let Err(e) = crate::registrations::broker::validate_auth_header(&body.auth_spec) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": { "code": "invalid_metadata", "message": e.to_string() } })),
        )
            .into_response();
    }
    if let Err(msg) = body.auth_spec.validate_op_reference() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": { "code": "invalid_op_reference", "message": msg } })),
        )
            .into_response();
    }
    if body.auth_spec.is_oauth()
        && body
            .auth_spec
            .oauth_session_label()
            .is_none_or(|label| label.trim().is_empty())
    {
        return (StatusCode::BAD_REQUEST, Json(json!({"error":{
            "code":"oauth_session_label_required",
            "message":"explicitly select a nonempty OAuth session label; use default literally when intended",
        }}))).into_response();
    }
    if body.auth_spec.is_oauth()
        && crate::oauth::refresh::selected_parameters(&body.auth_spec).is_none()
    {
        return (StatusCode::BAD_REQUEST, Json(json!({"error":{
            "code":"invalid_oauth_selection", "message":"select complete OAuth client and token endpoint metadata",
        }}))).into_response();
    }
    let agent = match state.admin.get_agent(&op, &agent_id_or_name).await {
        Ok(a) => a,
        Err(e) => return admin_err_response(e),
    };
    let previous = creds
        .get(agent.id, &registration)
        .await
        .ok()
        .flatten()
        .map(|o| o.auth_spec);
    let result = if body.require_live_bearer {
        creds
            .set_live_bearer(agent.id, &registration, &body.auth_spec)
            .await
    } else {
        creds.set(agent.id, &registration, &body.auth_spec).await
    };
    state
        .admin
        .audit_binding(
            &op,
            "agent_credential_set",
            super::authority_audit::BindingChange {
                agent_public_id: &agent.public_id,
                registration: &registration,
                binding: Some(&body.auth_spec),
                previous: previous.as_ref(),
                error: result.as_ref().err().map(|e| e.to_string()),
            },
        )
        .await;
    match result {
        Ok(()) => {
            // An `op_*` override must resolve without a restart (T2.2).
            state.resync_op_references().await;
            let mut resp = json!({
                "agent_public_id": agent.public_id,
                "registration": registration,
                "auth_spec": body.auth_spec,
            });
            // The selection is stored either way; say whether `op` could
            // resolve the reference, so a mistyped one isn't silent. The
            // answer names no value.
            if let (Some(reference), Some(resolver)) =
                (body.auth_spec.op_reference(), state.op_resolver.as_ref())
            {
                resp["op_status"] = if resolver.get(reference).is_some() {
                    "resolved"
                } else {
                    "degraded"
                }
                .into();
            }
            (StatusCode::OK, Json(resp)).into_response()
        }
        Err(e) => admin_err_response(e.into()),
    }
}

async fn op_set_agent_stored_credential(
    State(state): State<UdsState>,
    Extension(op): Extension<OperatorIdentity>,
    Path((agent_id_or_name, registration)): Path<(String, String)>,
    Json(body): Json<super::stored_credential::Input>,
) -> Response {
    super::stored_credential::set(state, op, agent_id_or_name, registration, body).await
}

async fn op_unset_agent_credential(
    State(state): State<UdsState>,
    Extension(op): Extension<OperatorIdentity>,
    Path((agent_id_or_name, registration)): Path<(String, String)>,
) -> Response {
    let Some(creds) = state.agent_creds.as_ref() else {
        return admin_err_response(crate::admin::service::AdminError::Backend(
            "agent_credential_overrides not wired".into(),
        ));
    };
    let agent = match state.admin.get_agent(&op, &agent_id_or_name).await {
        Ok(a) => a,
        Err(e) => return admin_err_response(e),
    };
    // Capture a stored override's ref before the delete so the sealed value
    // can be tombstoned once nothing points at it (T2.4).
    let previous = creds
        .get(agent.id, &registration)
        .await
        .ok()
        .flatten()
        .map(|o| o.auth_spec);
    let old_ref = previous
        .as_ref()
        .and_then(|a| a.stored_secret_ref().map(str::to_string));
    let deleted = creds.delete(agent.id, &registration).await;
    state
        .admin
        .audit_binding(
            &op,
            "agent_credential_unset",
            super::authority_audit::BindingChange {
                agent_public_id: &agent.public_id,
                registration: &registration,
                binding: None,
                previous: previous.as_ref(),
                error: deleted.as_ref().err().map(|e| e.to_string()),
            },
        )
        .await;
    if let Err(e) = deleted {
        return admin_err_response(crate::admin::service::AdminError::Backend(format!(
            "agent_credential_overrides.delete: {e}"
        )));
    }
    if let (Some(old), Some(secrets)) = (old_ref, state.credential_secrets.as_ref())
        && let Err(e) = secrets.tombstone_if_unreferenced(&old).await
    {
        tracing::warn!(error = %e, "tombstone of cleared agent-override credential ref failed");
    }
    state.resync_op_references().await;
    StatusCode::NO_CONTENT.into_response()
}

async fn op_list_agent_credentials(
    State(state): State<UdsState>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id_or_name): Path<String>,
) -> Response {
    let Some(creds) = state.agent_creds.as_ref() else {
        return admin_err_response(crate::admin::service::AdminError::Backend(
            "agent_credential_overrides not wired".into(),
        ));
    };
    let agent = match state.admin.get_agent(&op, &agent_id_or_name).await {
        Ok(a) => a,
        Err(e) => return admin_err_response(e),
    };
    match creds.list_for_agent(agent.id).await {
        Ok(rows) => {
            let arr: Vec<_> = rows
                .into_iter()
                .filter(|o| match &o.auth_spec {
                    crate::registrations::AuthSpec::ControlledOauth { owner_id, .. } => {
                        owner_id == &op.public_id
                    }
                    _ => true,
                })
                .map(|o| {
                    json!({
                        "registration": o.registration,
                        "auth_spec": o.auth_spec,
                        "created_at": o.created_at,
                        "updated_at": o.updated_at,
                    })
                })
                .collect();
            (
                StatusCode::OK,
                Json(json!({
                    "agent_public_id": agent.public_id,
                    "overrides": arr,
                })),
            )
                .into_response()
        }
        Err(e) => admin_err_response(crate::admin::service::AdminError::Backend(format!(
            "agent_credential_overrides.list: {e}"
        ))),
    }
}

// Avoid an unused-import warning in clippy when only headers are needed
// elsewhere — keep the import explicit for future expansion.
#[allow(dead_code)]
fn _unused(_h: &HeaderMap, _b: &Body) {}
