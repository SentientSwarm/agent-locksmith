use arc_swap::ArcSwap;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router, extract::State, middleware, routing};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Instant;
use tower_http::trace::TraceLayer;

use crate::auth;
use crate::auth_v2::AgentAuthenticator;
use crate::client_pool::ClientPool;
use crate::config::AppConfig;
use crate::mtls::MtlsAuthenticator;
use crate::proxy;
use crate::repo::AuditRepository;
use crate::response_controls::ResponseControls;
use crate::secret::ResolvedCreds;
use std::collections::HashMap;

pub struct AppState {
    pub native: Arc<crate::native::Runtime>,
    pub config: Arc<ArcSwap<AppConfig>>,
    pub started_at: Instant,
    pub client_pool: ClientPool,
    /// Audit sink (T3.1). `None` only in tests that build the router
    /// without the admin substrate (the daemon always has one since 3.0.0,
    /// AGENT-297); the proxy hot path then skips audit writes rather than
    /// fail.
    pub audit: Option<AuditRepository>,
    /// Resolved credential map (M5 / T5.1). Populated at startup by
    /// the daemon (`secret::resolve_tool_creds`) or by the eager
    /// sync helper used in test paths
    /// (`secret::resolve_tool_creds_sync_env_only`). The proxy hot
    /// path reads from this map; tools whose credentials are absent
    /// are inactive (degraded per INF-4).
    pub resolved_creds: Arc<ArcSwap<ResolvedCreds>>,
    /// Per-tool response controls (M7 / T7.2 / T7.3). Compiled once
    /// at AppState build; the proxy hot path looks up tool name and
    /// applies size-cap / content-type / redaction. Tools without a
    /// `response:` block are absent from the map and the proxy
    /// streams unchanged (M0..M6 behavior).
    pub response_controls: Arc<HashMap<String, ResponseControls>>,
    /// AGENT-262 — per-route inspection policies, compiled once (config
    /// load already validated them).
    pub inspection: Arc<crate::inspection::Inspection>,
    /// mTLS authenticator for the agent listener (post-v2 / #67). Only
    /// populated when the daemon is configured for `auth_mode: mtls`
    /// or `auth_mode: both`; absent under bearer-only deployments.
    /// Agent-auth middleware consults this when a peer cert is present
    /// in the request extensions.
    pub mtls_authenticator: Option<Arc<MtlsAuthenticator>>,
    /// Per-agent authenticator for the bearer path (M9 / B1). Named to
    /// match the existing `UdsState.agent_auth` field — the same `Arc`
    /// is shared across both consumers so admin self-service ops and
    /// the proxy hot path use one authenticator and one audit fanout.
    /// The daemon always populates it (the admin substrate is required
    /// since 3.0.0). `auth_middleware` uses it on every request; a
    /// router built without it fails closed (AGENT-318).
    pub agent_auth: Option<Arc<dyn AgentAuthenticator>>,
    /// Phase E.3 — registrations repo for the public discovery
    /// endpoints `/tools` and `/models`. Same Arc as
    /// `UdsState.registrations` (shared across admin + discovery).
    /// `None` only in tests that build the router without the admin
    /// substrate; the daemon always has it since 3.0.0 (AGENT-297); the
    /// discovery handlers then fall back to the YAML-loaded `config.tools`.
    pub registrations: Option<Arc<crate::registrations::RegistrationRepository>>,
    /// Phase E.6 — in-memory `Catalog` mirror of the registrations
    /// table. Empty when registrations isn't wired (a test router built
    /// without the admin substrate). The proxy hot path looks up by name;
    /// the discovery handlers can iterate by kind without round-tripping
    /// the DB.
    /// Refreshed by admin handlers after upsert/delete/enable so
    /// runtime state matches the DB without a daemon restart.
    pub catalog: Arc<ArcSwap<crate::registrations::Catalog>>,
    /// Phase F.5 — OAuth runtime state. `None` when
    /// `LOCKSMITH_OAUTH_SEALING_KEY` is unset — OAuth registrations in
    /// the catalog then surface `503 oauth_sealing_key_unset` from
    /// proxy hot path. `Some` enables proxy-side access-token
    /// injection + on-401 refresh + audit `oauth_session_id`.
    pub oauth: Option<OauthRuntime>,
    /// Phase G / D1 — per-agent account bindings: the credential each
    /// agent explicitly selected for a registration. There is no template
    /// fallback: an agent with no binding for a registration gets 403.
    /// `None` only in tests built without the admin substrate (AGENT-297),
    /// where every proxied request fails 503 (store unavailable).
    pub agent_creds: Option<crate::repo::AgentCredentialRepository>,
    /// Phase J (ADR-0008) — credential-store sealing key. `None` when
    /// `LOCKSMITH_CREDENTIAL_SEALING_KEY` is unset: the stored-credential
    /// admin routes 404 and any `stored_*` registration fails loud with a
    /// `503 credential_unresolved` at proxy time (T1.6). `Some` enables
    /// inject-time unseal of stored credential values.
    pub credential_sealing_key: Option<crate::secret::CredentialSealingKey>,
    /// Phase J (ADR-0008) — sealed `credential_secrets` store. `Some`
    /// only when `credential_sealing_key` is present, so "no key" cleanly
    /// means "feature off". The proxy hot path fetches the sealed bytes by
    /// `secret_ref` and unseals with `credential_sealing_key` (T1.6).
    pub credential_secrets: Option<crate::repo::CredentialSecretsRepository>,
    /// Phase J / M2 (LOG-2) — non-blocking operational-log emitter. `None`
    /// only in tests built without the admin substrate (AGENT-297); the
    /// proxy hot path then skips operational-log emits entirely. `Some`
    /// lets the proxy record degraded/credential-unresolved events on the
    /// operational-log stream (distinct from audit, secret-free).
    pub operational_log: Option<Arc<crate::operational_log_sink::OperationalLogEmitter>>,
    /// Brokered routes phase 3 — last health probe per broker route.
    pub broker_health: crate::registrations::broker_health::BrokerHealth,
    /// Phase J / M2 (CCS-8) — `op://` reference resolver cache. `None`
    /// when the `op` custody backend isn't wired. The proxy hot path
    /// injects `op` credentials from this cache (T2.3); resolution
    /// happens out-of-band (startup + catalog change), never per request.
    pub op_resolver: Option<Arc<crate::secret::OpResolver>>,
    /// AGENT-266 — per-agent, per-route limits, shared with the admin API
    /// so a write applies at once. Empty means unlimited.
    pub rate_limits: Arc<crate::ratelimit::RateLimiter>,
}

/// Bundle of OAuth runtime state shared between the proxy hot path
/// (this module) and the admin endpoints (`UdsState.oauth`). The
/// daemon constructs one of these and shares the same Arc-backed
/// fields with both consumers.
#[derive(Clone)]
pub struct OauthRuntime {
    pub sessions: crate::oauth::OauthSessionRepository,
    pub sealing_key: crate::oauth::SealingKey,
    pub locks: crate::oauth::refresh::RefreshLockMap,
    /// Token-endpoint clients, one per egress decision (AGENT-269).
    /// Built once at daemon startup so we don't allocate a fresh
    /// reqwest::Client for every refresh.
    pub token_clients: crate::client_pool::OauthClients,
}

fn compile_response_controls(cfg: &AppConfig) -> HashMap<String, ResponseControls> {
    let mut out = HashMap::new();
    for tool in &cfg.tools {
        let Some(rc_cfg) = &tool.response else {
            continue;
        };
        // parse_config_str validated the regex compile earlier; this
        // unwrap is structurally safe.
        match ResponseControls::compile(rc_cfg) {
            Ok(rc) => {
                out.insert(tool.name.clone(), rc);
            }
            Err(e) => {
                tracing::error!(
                    tool = %tool.name,
                    error = %e,
                    "response_controls compile failed at AppState build (config validation should have caught this)"
                );
            }
        }
    }
    out
}

pub fn build_app(config: AppConfig) -> Router {
    build_app_with_shared_config(Arc::new(ArcSwap::from_pointee(config)))
}

/// Build the agent router using a shared config snapshot. M2's daemon
/// runtime calls this so the agent listener and the AdminService observe
/// the same `ArcSwap<AppConfig>` (single source of truth for hot reload).
pub fn build_app_with_shared_config(config: Arc<ArcSwap<AppConfig>>) -> Router {
    build_app_with_audit(config, None)
}

/// Build the agent router with an optional audit sink. M3 calls this so
/// the proxy hot path emits one audit row per request. This convenience
/// entry has no real agent authenticator and does not resolve credentials.
/// Credentialed deployments use the full constructor with registered-agent
/// authentication and an explicit selection repository.
pub fn build_app_with_audit(
    config: Arc<ArcSwap<AppConfig>>,
    audit: Option<AuditRepository>,
) -> Router {
    // This convenience entry has no real agent authenticator. Credentialed
    // routes are denied before resolution; no shared account needs reading.
    build_app_with_audit_and_creds(
        config,
        audit,
        Arc::new(ArcSwap::from_pointee(Default::default())),
    )
}

/// Full-power constructor used by the daemon: caller supplies an
/// already-resolved credentials map (typically built via the async
/// `secret::resolve_tool_creds` so sealed/Vault/AWS paths work).
pub fn build_app_with_audit_and_creds(
    config: Arc<ArcSwap<AppConfig>>,
    audit: Option<AuditRepository>,
    resolved_creds: Arc<ArcSwap<ResolvedCreds>>,
) -> Router {
    build_app_full(config, audit, resolved_creds, None, None)
}

/// Full-power constructor (post-v2 / #67 + M9): supplies all M0..M7
/// state plus the optional MtlsAuthenticator (#67) and the optional
/// BearerAuthenticator (M9). With `Some(...)` for `agent_auth`,
/// `auth_middleware` enforces per-agent bearer authentication on every
/// request; with `None` (tests only) every authenticated route fails
/// closed, since legacy shared-bearer mode was removed in 3.0.0.
pub fn build_app_full(
    config: Arc<ArcSwap<AppConfig>>,
    audit: Option<AuditRepository>,
    resolved_creds: Arc<ArcSwap<ResolvedCreds>>,
    mtls_authenticator: Option<Arc<MtlsAuthenticator>>,
    agent_auth: Option<Arc<dyn AgentAuthenticator>>,
) -> Router {
    build_app_full_with_registrations(
        config,
        audit,
        resolved_creds,
        mtls_authenticator,
        agent_auth,
        None,
    )
}

/// Phase E.3 entrypoint — extends `build_app_full` with the
/// registrations repo so `/tools` and `/models` discovery endpoints
/// read from the registrations table when wired. `None` preserves the
/// M9 / pre-Phase-E behavior (discovery falls back to `config.tools`).
///
/// Phase E.6 added an in-memory `Catalog` cache; this entry point
/// constructs an empty one so existing callers keep their signature.
/// Daemon and integration tests that need a populated catalog use
/// [`build_app_full_with_catalog`].
pub fn build_app_full_with_registrations(
    config: Arc<ArcSwap<AppConfig>>,
    audit: Option<AuditRepository>,
    resolved_creds: Arc<ArcSwap<ResolvedCreds>>,
    mtls_authenticator: Option<Arc<MtlsAuthenticator>>,
    agent_auth: Option<Arc<dyn AgentAuthenticator>>,
    registrations: Option<Arc<crate::registrations::RegistrationRepository>>,
) -> Router {
    let catalog = Arc::new(ArcSwap::from_pointee(
        crate::registrations::Catalog::default(),
    ));
    build_app_full_with_catalog(
        config,
        audit,
        resolved_creds,
        mtls_authenticator,
        agent_auth,
        registrations,
        catalog,
    )
}

/// Phase E.6 entrypoint — extends [`build_app_full_with_registrations`]
/// with a pre-built `ArcSwap<Catalog>`. The daemon path calls this
/// after the seed loader and legacy bootstrap have populated the
/// registrations table; it loads the catalog from the repo, resolves
/// AuthSpec env vars into `resolved_creds`, and passes both in.
///
/// Phase F.5 added an optional `OauthRuntime` for OAuth proxy
/// dispatch — this entry point passes `None`. The daemon-bound entry
/// point [`build_app_full_with_oauth`] takes the runtime and wires
/// it into AppState.
#[allow(clippy::too_many_arguments)]
pub fn build_app_full_with_catalog(
    config: Arc<ArcSwap<AppConfig>>,
    audit: Option<AuditRepository>,
    resolved_creds: Arc<ArcSwap<ResolvedCreds>>,
    mtls_authenticator: Option<Arc<MtlsAuthenticator>>,
    agent_auth: Option<Arc<dyn AgentAuthenticator>>,
    registrations: Option<Arc<crate::registrations::RegistrationRepository>>,
    catalog: Arc<ArcSwap<crate::registrations::Catalog>>,
) -> Router {
    build_app_full_with_oauth(
        config,
        audit,
        resolved_creds,
        mtls_authenticator,
        agent_auth,
        registrations,
        catalog,
        None,
    )
}

/// Phase F.5 entrypoint — same as [`build_app_full_with_catalog`] but
/// also takes an optional `OauthRuntime`. Daemon path uses this when
/// `LOCKSMITH_OAUTH_SEALING_KEY` is set.
///
/// Phase G entrypoint forwards to [`build_app_full_with_phase_g`] with
/// no agent_creds — preserves the existing 8-arg signature for callers
/// (and there are many) that don't yet wire per-agent overrides.
#[allow(clippy::too_many_arguments)]
pub fn build_app_full_with_oauth(
    config: Arc<ArcSwap<AppConfig>>,
    audit: Option<AuditRepository>,
    resolved_creds: Arc<ArcSwap<ResolvedCreds>>,
    mtls_authenticator: Option<Arc<MtlsAuthenticator>>,
    agent_auth: Option<Arc<dyn AgentAuthenticator>>,
    registrations: Option<Arc<crate::registrations::RegistrationRepository>>,
    catalog: Arc<ArcSwap<crate::registrations::Catalog>>,
    oauth: Option<OauthRuntime>,
) -> Router {
    build_app_full_with_phase_g(
        config,
        audit,
        resolved_creds,
        mtls_authenticator,
        agent_auth,
        registrations,
        catalog,
        oauth,
        None,
    )
}

/// Phase G entrypoint — same as [`build_app_full_with_oauth`] but also
/// takes an optional `AgentCredentialRepository`. Daemon path uses
/// this once the admin substrate is wired so per-agent credential
/// overrides are honored on the proxy hot path.
///
/// Phase J entrypoint forwards to [`build_app_full_with_phase_j`] with
/// no credential-store wiring — preserves the existing 9-arg signature
/// for the many callers that don't need the `stored` custody backend.
#[allow(clippy::too_many_arguments)]
pub fn build_app_full_with_phase_g(
    config: Arc<ArcSwap<AppConfig>>,
    audit: Option<AuditRepository>,
    resolved_creds: Arc<ArcSwap<ResolvedCreds>>,
    mtls_authenticator: Option<Arc<MtlsAuthenticator>>,
    agent_auth: Option<Arc<dyn AgentAuthenticator>>,
    registrations: Option<Arc<crate::registrations::RegistrationRepository>>,
    catalog: Arc<ArcSwap<crate::registrations::Catalog>>,
    oauth: Option<OauthRuntime>,
    agent_creds: Option<crate::repo::AgentCredentialRepository>,
) -> Router {
    build_app_full_with_phase_j(
        config,
        audit,
        resolved_creds,
        mtls_authenticator,
        agent_auth,
        registrations,
        catalog,
        oauth,
        agent_creds,
        None,
        None,
    )
}

/// Phase J entrypoint (ADR-0008) — same as [`build_app_full_with_phase_g`]
/// but also takes the optional credential-store sealing key + sealed
/// `credential_secrets` repo for the `stored` custody backend. The daemon
/// path uses this when `LOCKSMITH_CREDENTIAL_SEALING_KEY` is set so the
/// proxy hot path can unseal stored credential values at inject-time
/// (T1.6). Both are `None` when the feature is off — a `stored_*`
/// registration then fails loud with `503 credential_unresolved`.
#[allow(clippy::too_many_arguments)]
pub fn build_app_full_with_phase_j(
    config: Arc<ArcSwap<AppConfig>>,
    audit: Option<AuditRepository>,
    resolved_creds: Arc<ArcSwap<ResolvedCreds>>,
    mtls_authenticator: Option<Arc<MtlsAuthenticator>>,
    agent_auth: Option<Arc<dyn AgentAuthenticator>>,
    registrations: Option<Arc<crate::registrations::RegistrationRepository>>,
    catalog: Arc<ArcSwap<crate::registrations::Catalog>>,
    oauth: Option<OauthRuntime>,
    agent_creds: Option<crate::repo::AgentCredentialRepository>,
    credential_sealing_key: Option<crate::secret::CredentialSealingKey>,
    credential_secrets: Option<crate::repo::CredentialSecretsRepository>,
) -> Router {
    build_app_full_with_phase_k(
        config,
        audit,
        resolved_creds,
        mtls_authenticator,
        agent_auth,
        registrations,
        catalog,
        oauth,
        agent_creds,
        credential_sealing_key,
        credential_secrets,
        None,
        None,
    )
}

/// Phase J / M2 entrypoint — same as [`build_app_full_with_phase_j`] but
/// also takes the optional operational-log emitter (LOG-2) and the
/// optional `op://` resolver cache (CCS-8). The daemon path uses this so
/// the proxy hot path can emit operational-log events (distinct from
/// audit, secret-free) and inject `op` credentials from the pre-resolved
/// cache. Both are `None` for the many callers (and tests) that don't
/// need them.
#[allow(clippy::too_many_arguments)]
pub fn build_app_full_with_phase_k(
    config: Arc<ArcSwap<AppConfig>>,
    audit: Option<AuditRepository>,
    resolved_creds: Arc<ArcSwap<ResolvedCreds>>,
    mtls_authenticator: Option<Arc<MtlsAuthenticator>>,
    agent_auth: Option<Arc<dyn AgentAuthenticator>>,
    registrations: Option<Arc<crate::registrations::RegistrationRepository>>,
    catalog: Arc<ArcSwap<crate::registrations::Catalog>>,
    oauth: Option<OauthRuntime>,
    agent_creds: Option<crate::repo::AgentCredentialRepository>,
    credential_sealing_key: Option<crate::secret::CredentialSealingKey>,
    credential_secrets: Option<crate::repo::CredentialSecretsRepository>,
    operational_log: Option<Arc<crate::operational_log_sink::OperationalLogEmitter>>,
    op_resolver: Option<Arc<crate::secret::OpResolver>>,
) -> Router {
    let native = crate::native::Runtime::new(
        config.load().mcp.clone(),
        registrations.clone(),
        catalog.clone(),
    );
    build_app_full_with_native(
        config,
        audit,
        resolved_creds,
        mtls_authenticator,
        agent_auth,
        registrations,
        catalog,
        oauth,
        agent_creds,
        credential_sealing_key,
        credential_secrets,
        operational_log,
        op_resolver,
        native,
        Default::default(),
        Default::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_app_full_with_native(
    config: Arc<ArcSwap<AppConfig>>,
    audit: Option<AuditRepository>,
    resolved_creds: Arc<ArcSwap<ResolvedCreds>>,
    mtls_authenticator: Option<Arc<MtlsAuthenticator>>,
    agent_auth: Option<Arc<dyn AgentAuthenticator>>,
    registrations: Option<Arc<crate::registrations::RegistrationRepository>>,
    catalog: Arc<ArcSwap<crate::registrations::Catalog>>,
    oauth: Option<OauthRuntime>,
    agent_creds: Option<crate::repo::AgentCredentialRepository>,
    credential_sealing_key: Option<crate::secret::CredentialSealingKey>,
    credential_secrets: Option<crate::repo::CredentialSecretsRepository>,
    operational_log: Option<Arc<crate::operational_log_sink::OperationalLogEmitter>>,
    op_resolver: Option<Arc<crate::secret::OpResolver>>,
    native: Arc<crate::native::Runtime>,
    broker_health: crate::registrations::broker_health::BrokerHealth,
    rate_limits: Arc<crate::ratelimit::RateLimiter>,
) -> Router {
    let snapshot = config.load();
    let response_controls = Arc::new(compile_response_controls(&snapshot));
    let inspection = Arc::new(
        // AGENT-270: config load validates this, so failing here means the
        // config was built another way. Never fall back to no inspection,
        // which would forward every route unscanned.
        crate::inspection::config::compile(snapshot.inspection.as_ref()).unwrap_or_else(|e| {
            panic!("inspection config does not compile; refusing to serve without it: {e}")
        }),
    );
    drop(snapshot);
    let state = Arc::new(AppState {
        native,
        config,
        started_at: Instant::now(),
        client_pool: ClientPool::new(),
        audit,
        resolved_creds,
        response_controls,
        inspection,
        mtls_authenticator,
        agent_auth,
        registrations,
        catalog,
        oauth,
        agent_creds,
        credential_sealing_key,
        credential_secrets,
        operational_log,
        op_resolver,
        broker_health,
        rate_limits,
    });

    router(state)
}

fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/mcp/{name}", routing::any(crate::native::endpoint))
        .route(
            "/mcp/{name}/compact",
            routing::any(crate::native::compact_endpoint),
        )
        // k8s-style health endpoints (INF-3 / Q-18). Unauthenticated by
        // design — orchestrators should not need credentials to probe the
        // process. /health is preserved as an alias to /livez for
        // backward compatibility with M0 deployments.
        .route("/livez", routing::get(livez_handler))
        .route("/health", routing::get(livez_handler))
        .route("/readyz", routing::get(readyz_handler))
        .route("/version", routing::get(version_handler))
        // Agent skill (M9 / B1 follow-up). One auth-OPTIONAL route:
        // - No `Authorization` header → generic form (no tool/model
        //   leak). The auth middleware lets the request through
        //   unauthenticated for /skill specifically.
        // - Valid `Authorization: Bearer lk_...` → personalized form
        //   (the agent's resolved tool catalog, ACL, audit-debug
        //   recipes). The auth middleware runs the full bearer path,
        //   stamps `AgentIdentity` into request extensions, and the
        //   handler dispatches to the personalized renderer.
        // - Invalid bearer → 401 (no silent downgrade — preserves the
        //   §4.7.9 envelope contract).
        .route("/skill", routing::get(skill_handler))
        // AGENT-414 F-002 (C3): one embedded skill by name, always the
        // generic text, public and cacheable; auth-optional like /skill.
        .route("/skill/{name}", routing::get(named_skill_handler))
        // `{name}` never matches an empty segment: without this, `/skill/`
        // would be a bare 404 rather than the not_found envelope.
        .route("/skill/", routing::get(named_skill_handler))
        .route("/tools", routing::get(tools_handler))
        .route("/models", routing::get(models_handler))
        .route(
            "/api/{tool_name}/{*path}",
            routing::any(proxy::proxy_handler),
        )
        // AGENT-290 — `{*path}` never matches an empty tail, so the
        // upstream's root needs its own routes.
        .route("/api/{tool_name}/", routing::any(proxy::proxy_root_handler))
        .route("/api/{tool_name}", routing::any(proxy::proxy_root_handler))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::auth_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::native::boundary,
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Liveness: process is up. Returns 200 unless the process is so broken it
/// cannot serve a fixed response. INF-3.
async fn livez_handler(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "status": "live",
        "uptime_seconds": state.started_at.elapsed().as_secs(),
    }))
}

/// Readiness: process is ready to serve traffic. Returns 503
/// `database_unwritable` while the database does not take writes
/// (AGENT-251), and 503 `tool_credentials_unresolved` unless every tool
/// that declares an `auth` block has a resolved credential (non-empty
/// value). Tools without auth declarations are always ready.
///
/// "Required backend" semantics (per INF-3 / Q-18 / A-4): in M1, all tools
/// are considered required. M2 introduces per-tool `on_secret_failure:
/// degraded` to opt out of the readiness check.
async fn readyz_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    // AGENT-251: a daemon that cannot write its database cannot keep the
    // one-audit-row-per-request promise, so it is not ready. The flag is
    // set by a failed audit insert or write probe and cleared by the next
    // successful write (`repo::write_health`).
    if state
        .audit
        .as_ref()
        .is_some_and(|audit| !audit.write_health().writable())
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "not_ready",
                "reason": "database_unwritable",
            })),
        )
            .into_response();
    }

    let config = state.config.load();
    let resolved = state.resolved_creds.load();
    let unconfigured: Vec<&str> = config
        .tools
        .iter()
        .filter(|t| match &t.auth {
            Some(_) => !resolved.contains_key(&t.name),
            None => false,
        })
        .map(|t| t.name.as_str())
        .collect();

    if !unconfigured.is_empty() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "not_ready",
                "reason": "tool_credentials_unresolved",
                "tools": unconfigured,
            })),
        )
            .into_response();
    }

    // Brokered routes phase 3 — counts only: /readyz is unauthenticated,
    // so it never names routes. A down broker does not fail readiness.
    let brokers = state.broker_health.counts(&state.catalog.load());
    Json(json!({
        "status": "ready",
        "uptime_seconds": state.started_at.elapsed().as_secs(),
        "brokers": { "up": brokers.up, "down": brokers.down, "unknown": brokers.unknown },
    }))
    .into_response()
}

/// Build metadata. Unauthenticated; useful for incident response and
/// debugging. INF-3.
async fn version_handler() -> Json<Value> {
    Json(crate::build_info::document(env!("CARGO_PKG_NAME")))
}

/// `/skill` — auth-optional. Dispatches to the personalized form when
/// `AgentIdentity` is in request extensions (the auth middleware
/// stamped it after validating a bearer); otherwise renders the
/// generic form (no operational leak). Cache headers vary by form:
/// generic is `public, max-age=86400` (embedded at build time, same
/// per binary); personalized is `private, no-cache, no-store`
/// (operators can change an agent's ACL at any time and the body
/// embeds per-agent detail).
async fn skill_handler(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    let identity = req
        .extensions()
        .get::<crate::auth_v2::AgentIdentity>()
        .cloned();
    match identity {
        Some(ref id) => {
            // ACL eligibility only, not binding existence/source health.
            // Source of truth: same path /tools uses (catalog_listing
            // over the registrations table when wired, fallback to
            // legacy config.tools when not). Pre-Phase-E this returned
            // legacy ToolConfig entries via config.active_tools_against;
            // post-Phase-E that always returned empty for catalog
            // deployments because tools live in the registrations table.
            // AGENT-414 (C5): model routes too, from the /models listing.
            let tools = catalog_listing(&state, Some(id), crate::registrations::Kind::Tool).await;
            let models = catalog_listing(&state, Some(id), crate::registrations::Kind::Model).await;
            skill_response(
                crate::skill::render_authenticated(id, &tools, &models),
                "private, no-cache, no-store",
            )
        }
        None => skill_response(
            crate::skill::render_unauthenticated(),
            "public, max-age=86400",
        ),
    }
}

/// `/skill/{name}` — one embedded skill (`locksmith` or a service skill under
/// `skills/`), the same bytes for every caller: a bearer is checked by the
/// auth middleware like `/skill`'s, but never personalizes the body. Any other
/// name, including one that fails path decoding, is 404 `not_found`; the body
/// never echoes the requested name.
async fn named_skill_handler(
    name: Result<axum::extract::Path<String>, axum::extract::rejection::PathRejection>,
) -> Response {
    match name.ok().and_then(|n| crate::skill::named(&n.0)) {
        Some(body) => skill_response(body.to_string(), "public, max-age=86400"),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {
                "message": "Unknown skill",
                "type": "not_found",
                "code": "not_found",
            }})),
        )
            .into_response(),
    }
}

/// Common response shape for both `/skill` handlers: markdown body,
/// `text/markdown; charset=utf-8` content type, caller-supplied
/// `Cache-Control` (unauth → public/cacheable; auth → private/no-cache).
fn skill_response(body: String, cache_control: &'static str) -> Response {
    use axum::http::HeaderValue;
    let mut resp = body.into_response();
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/markdown; charset=utf-8"),
    );
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    resp
}

async fn tools_handler(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
) -> Json<Value> {
    let identity = req.extensions().get::<crate::auth_v2::AgentIdentity>();
    let tools = catalog_listing(&state, identity, crate::registrations::Kind::Tool).await;
    Json(json!({ "tools": tools }))
}

async fn models_handler(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
) -> Json<Value> {
    let identity = req.extensions().get::<crate::auth_v2::AgentIdentity>();
    let models = catalog_listing(&state, identity, crate::registrations::Kind::Model).await;
    Json(json!({ "models": models }))
}

/// Render a public discovery listing (used by `/tools` and `/models`).
///
/// When the registrations repo is wired (Phase E.3+), reads from the
/// registrations table — kind-discriminated, ACL-filtered, drops
/// `disabled=true` rows. When the repo is `None` (a test router built
/// without the admin substrate, AGENT-297), falls back to the YAML-loaded
/// `config.tools` for `/tools` and returns an empty array for
/// `/models` (pre-Phase-E deployments had no model concept).
async fn catalog_listing(
    state: &Arc<AppState>,
    identity: Option<&crate::auth_v2::AgentIdentity>,
    kind: crate::registrations::Kind,
) -> Vec<Value> {
    if let Some(repo) = state.registrations.as_ref() {
        match crate::registrations::api::list_public(
            repo.as_ref(),
            &state.catalog.load(),
            kind,
            identity,
        )
        .await
        {
            Ok(items) => return items,
            Err(e) => {
                let _ = e;
                tracing::error!("registrations discovery unavailable; returning empty");
                return Vec::new();
            }
        }
    }

    // Fallback: pre-Phase-E behavior. Only honors `kind=tool` (config has
    // no model concept). `kind=model` returns empty. ACL filter still
    // applies via AgentIdentity::allows_tool.
    if !matches!(kind, crate::registrations::Kind::Tool) {
        return Vec::new();
    }
    let config = state.config.load();
    let resolved = state.resolved_creds.load();
    config
        .active_tools_against(&resolved)
        .iter()
        .filter(|t| identity.is_none_or(|id| id.allows_tool(&t.name).is_ok()))
        .map(|t| {
            json!({
                "name": t.name,
                "type": "api",
                "path": format!("/api/{}", t.name),
                "description": t.description,
                "activation": "configuration_only",
                "credential_readiness": "not_checked",
            })
        })
        .collect()
}
