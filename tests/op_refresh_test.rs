//! AGENT-477 F-010 — `POST /admin/operator/op/refresh` and `locksmith op refresh`.
//!
//! The proxy and the admin router share one catalog and one OpResolver
//! backed by a fake `op` whose values and availability the test changes.

use agent_locksmith::admin::AdminService;
use agent_locksmith::admin::uds::{UdsState, build_router};
use agent_locksmith::app::build_app_full_with_phase_k;
use agent_locksmith::auth_v2::{AgentAuthenticator, BearerAuthenticator, OperatorAuthenticator};
use agent_locksmith::config::parse_config_str;
use agent_locksmith::migrations::open_and_migrate;
use agent_locksmith::registrations::{
    AuthSpec, Catalog, Kind, Registration, RegistrationRepository,
};
use agent_locksmith::repo::{AgentRepository, BootstrapTokenRepository};
use agent_locksmith::secret::{OpCommand, OpResolver, resync_op_references};
use agent_locksmith::{argon2_helper, token};
use arc_swap::ArcSwap;
use axum_test::TestServer;
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[path = "support/bindings.rs"]
mod bindings;

/// Fake `op`: values and availability are changed by the test.
#[derive(Default)]
struct FakeOpState {
    values: HashMap<String, String>,
    available: bool,
}
struct FakeOp(Arc<Mutex<FakeOpState>>);
impl OpCommand for FakeOp {
    fn read(&self, reference: &str) -> Result<SecretString, String> {
        let s = self.0.lock().unwrap();
        if !s.available {
            return Err("op unavailable".into());
        }
        s.values
            .get(reference)
            .map(|v| SecretString::from(v.clone()))
            .ok_or_else(|| "item not found".into())
    }
}

struct H {
    _dir: TempDir,
    proxy: TestServer,
    admin: TestServer,
    agent_bearer: String,
    op_token: String,
    mock: MockServer,
    fake: Arc<Mutex<FakeOpState>>,
}

const REF: &str = "op://vault/item/field";

async fn setup(op_available_at_start: bool) -> H {
    let dir = TempDir::new().unwrap();
    let pool = open_and_migrate(&dir.path().join("locksmith.db"))
        .await
        .unwrap();
    let agents = AgentRepository::new(pool.clone());
    let registrations = Arc::new(RegistrationRepository::new(pool.clone()));
    let mock = MockServer::start().await;
    let auth = AuthSpec::OpBearer {
        reference: REF.to_string(),
    };
    let r = Registration::new(
        "op-api".into(),
        Kind::Model,
        "op".into(),
        mock.uri(),
        auth.clone(),
    );
    registrations.create(&r).await.unwrap();
    let catalog = Arc::new(ArcSwap::from_pointee(
        Catalog::from_repo(registrations.as_ref()).await.unwrap(),
    ));
    let cfg = Arc::new(ArcSwap::from_pointee(
        parse_config_str("listen:\n  host: 127.0.0.1\n  port: 9200\ntools: []\n").unwrap(),
    ));

    let (pid, secret) = agents
        .create(
            "agent-1",
            None,
            Some(&["op-api".to_string()]),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    let agent_bearer = format!("Bearer lk_{pid}.{}", secret.expose_secret());
    let bindings = bindings::select(&agents, &pool, &pid, &[("op-api", auth)]).await;

    let fake = Arc::new(Mutex::new(FakeOpState {
        values: HashMap::from([(REF.to_string(), "value-A".to_string())]),
        available: op_available_at_start,
    }));
    let resolver = Arc::new(OpResolver::new(Box::new(FakeOp(fake.clone())), None));
    resync_op_references(&resolver, &catalog, None).await;

    // Operator credentials for the admin router.
    let op_tok = token::StructuredToken::generate(token::TokenNamespace::Operator);
    let hash =
        argon2_helper::hash(&SecretString::from(op_tok.secret.expose().to_string())).unwrap();
    let ops_path = dir.path().join("operators.yaml");
    std::fs::write(
        &ops_path,
        format!(
            "operators:\n  - name: alice\n    public_id: \"{}\"\n    token_hash: \"{}\"\n",
            op_tok.public_id.as_str(),
            hash
        ),
    )
    .unwrap();

    let bearer: Arc<dyn AgentAuthenticator> =
        Arc::new(BearerAuthenticator::new(agents.clone()).unwrap());
    let app = build_app_full_with_phase_k(
        cfg.clone(),
        None,
        Arc::new(ArcSwap::from_pointee(Default::default())),
        None,
        Some(bearer.clone()),
        Some(registrations),
        catalog.clone(),
        None,
        Some(bindings),
        None,
        None,
        None,
        Some(resolver.clone()),
    );
    let admin_svc = Arc::new(AdminService::new(
        agents.clone(),
        BootstrapTokenRepository::new(pool.clone()),
        cfg,
    ));
    let state = UdsState {
        broker_health: Default::default(),
        admin: admin_svc,
        agent_auth: Arc::new(BearerAuthenticator::new(agents).unwrap()),
        operator_auth: Arc::new(OperatorAuthenticator::load(&ops_path).unwrap()),
        operator_mtls: None,
        registrations: None,
        catalog: Some(catalog),
        resolved_creds: None,
        oauth: None,
        agent_creds: None,
        credential_sealing_key: None,
        credential_secrets: None,
        operational_log: None,
        operational_log_store: None,
        op_resolver: Some(resolver),
    };
    H {
        _dir: dir,
        proxy: TestServer::new(app),
        admin: TestServer::new(build_router(state)),
        agent_bearer,
        op_token: format!("Bearer {}", op_tok.wire_format()),
        mock,
        fake,
    }
}

async fn mount_upstream(h: &H, value: &str) {
    h.mock.reset().await;
    Mock::given(method("GET"))
        .and(path("/v1/ping"))
        .and(header("authorization", format!("Bearer {value}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&h.mock)
        .await;
}

async fn call(h: &H) -> u16 {
    h.proxy
        .get("/api/op-api/v1/ping")
        .add_header("authorization", &h.agent_bearer)
        .await
        .status_code()
        .as_u16()
}

async fn refresh(h: &H, body: Option<Value>) -> axum_test::TestResponse {
    let req = h
        .admin
        .post("/admin/operator/op/refresh")
        .add_header("authorization", &h.op_token);
    match body {
        Some(b) => req.json(&b).await,
        None => req.await,
    }
}

#[tokio::test]
async fn refresh_one_reference_then_all_then_auth() {
    let h = setup(true).await;

    // A is injected.
    mount_upstream(&h, "value-A").await;
    assert_eq!(call(&h).await, 200);

    // Changing the fake alone changes nothing: the cache is not re-read.
    h.fake
        .lock()
        .unwrap()
        .values
        .insert(REF.into(), "value-B".into());
    assert_eq!(
        call(&h).await,
        200,
        "still injects A (upstream only accepts A)"
    );
    mount_upstream(&h, "value-B").await;
    assert_ne!(
        call(&h).await,
        200,
        "upstream now wants B; proxy still sends A"
    );

    // Refresh the one reference.
    let resp = refresh(&h, Some(json!({ "reference": REF }))).await;
    resp.assert_status_ok();
    let body: Value = resp.json();
    assert_eq!(
        body,
        json!({ "results": [{ "reference": REF, "status": "refreshed" }] })
    );
    assert_eq!(call(&h).await, 200, "next call injects B");

    // Refresh with no reference: one outcome per reference, no values.
    h.fake
        .lock()
        .unwrap()
        .values
        .insert(REF.into(), "value-C".into());
    let resp = refresh(&h, None).await;
    resp.assert_status_ok();
    let text = resp.text();
    assert!(!text.contains("value-"), "response leaks a value: {text}");
    let body: Value = resp.json();
    assert_eq!(body["results"].as_array().unwrap().len(), 1);
    assert_eq!(body["results"][0]["status"], "refreshed");

    // An unknown reference is 404, and a failed read is reported, not hidden.
    refresh(&h, Some(json!({ "reference": "op://x/y/z" })))
        .await
        .assert_status(axum::http::StatusCode::NOT_FOUND);
    h.fake.lock().unwrap().available = false;
    let body: Value = refresh(&h, None).await.json();
    assert_eq!(body["results"][0]["status"], "failed");

    // No operator token: 401. An agent token is no better.
    h.admin
        .post("/admin/operator/op/refresh")
        .await
        .assert_status(axum::http::StatusCode::UNAUTHORIZED);
    h.admin
        .post("/admin/operator/op/refresh")
        .add_header("authorization", &h.agent_bearer)
        .await
        .assert_status(axum::http::StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn degraded_at_startup_then_refresh_restores_without_restart() {
    let h = setup(false).await;
    mount_upstream(&h, "value-A").await;
    assert_eq!(call(&h).await, 503, "op unavailable at startup: degraded");

    h.fake.lock().unwrap().available = true;
    let body: Value = refresh(&h, None).await.json();
    assert_eq!(body["results"][0]["status"], "refreshed");
    assert_eq!(call(&h).await, 200, "restored with no restart");
}

#[test]
fn cli_without_operator_token_exits_nonzero() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_locksmith"))
        .args(["--socket", "/nonexistent/admin.sock", "op", "refresh"])
        .env_remove("LOCKSMITH_OP_TOKEN")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3), "{out:?}");
}
