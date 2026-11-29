//! AGENT-412 (F-002) — route request policies persist in SQLite
//! (migration 0030, `route_request_policies`) and are written atomically.
//!
//! Proves over the admin router and the repositories: a stored policy is
//! byte-identical after a seed reload, disable/enable, route PUT (description,
//! upstream, egress), key rotation and a backend switch; a protocol change is
//! refused while a policy exists (409 `request_policy_present`, spec Choices
//! C11); deleting the route removes the policy; set and clear refuse missing,
//! infra and native routes; and a write interrupted by a competing
//! transaction leaves the old or the new value, never a partial one.

#[path = "support/broker.rs"]
mod broker;

use agent_locksmith::config::EgressMode;
use agent_locksmith::registrations::backends::{BackendRepository, RouteBackend};
use agent_locksmith::registrations::{AuthSpec, RegistrationRepository, seed_loader};
use agent_locksmith::repo::{RoutePolicyError, RoutePolicyRepository, StoredRoutePolicy};
use agent_locksmith::request_policy::{RequestPolicy, Rule};
use axum::http::Method;
use broker::{H, setup, upstream_body};
use serde_json::{Value, json};
use sqlx::sqlite::SqliteConnectOptions;
use std::time::Duration;

fn rule(methods: &[&str], path: &str) -> Rule {
    Rule {
        methods: methods.iter().map(|m| m.to_string()).collect(),
        path: path.into(),
    }
}

/// The checks-route shape: GET and HEAD on one read path, no deny rules.
fn checks_policy() -> RequestPolicy {
    RequestPolicy {
        allow: vec![rule(
            &["GET", "HEAD"],
            "/repos/example-org/*/commits/*/check-runs",
        )],
        deny: vec![],
    }
}

/// The deny-fenced shape: everything except DELETE and hooks.
fn fenced_policy() -> RequestPolicy {
    RequestPolicy {
        allow: vec![rule(&["*"], "/**")],
        deny: vec![
            rule(&["DELETE"], "/**"),
            rule(&["*"], "/repos/*/*/hooks/**"),
        ],
    }
}

fn code(r: &axum_test::TestResponse) -> String {
    r.json::<Value>()["error"]["code"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

/// The raw stored column, compared byte for byte.
async fn stored(h: &H, route: &str) -> Option<String> {
    sqlx::query_scalar("SELECT policy FROM route_request_policies WHERE registration = ?")
        .bind(route)
        .fetch_optional(&h.pool)
        .await
        .unwrap()
}

async fn put_tool(h: &H, name: &str, body: Value) -> axum_test::TestResponse {
    h.op_req(Method::PUT, &format!("/tools/{name}"))
        .json(&body)
        .await
}

fn seed_yaml(version: &str, description: &str) -> String {
    format!(
        "version: \"{version}\"\nentries:\n  - name: gh\n    kind: tool\n    \
         description: \"{description}\"\n    upstream: \"https://a.example\"\n    \
         auth:\n      kind: none\n"
    )
}

#[tokio::test]
async fn policy_survives_route_changes_byte_identical() {
    let h = setup().await;
    let registrations = RegistrationRepository::new(h.pool.clone());
    seed_loader::apply_catalog(&registrations, &seed_yaml("1.0.0", "seeded"))
        .await
        .unwrap();
    let policies = RoutePolicyRepository::new(h.pool.clone());
    policies.set("gh", &fenced_policy()).await.unwrap();
    let before = stored(&h, "gh").await.expect("policy stored");
    assert_eq!(
        policies.get("gh").await.unwrap(),
        Some(StoredRoutePolicy::Valid(fenced_policy()))
    );

    // (e) Seed reload: the loader updates the seed row through repo.upsert.
    seed_loader::apply_catalog(&registrations, &seed_yaml("1.0.1", "reseeded"))
        .await
        .unwrap();
    let row = registrations.get("gh").await.unwrap().unwrap();
    assert_eq!(
        row.description, "reseeded",
        "the seed reload did update the row"
    );
    assert_eq!(
        stored(&h, "gh").await.as_ref(),
        Some(&before),
        "seed reload"
    );

    // (b) Disable (DELETE on a seed row) then enable.
    h.op_req(Method::DELETE, "/tools/gh")
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);
    assert!(registrations.get("gh").await.unwrap().unwrap().disabled);
    assert_eq!(stored(&h, "gh").await.as_ref(), Some(&before), "disable");
    h.op_req(Method::POST, "/tools/gh/enable")
        .await
        .assert_status_success();
    assert!(!registrations.get("gh").await.unwrap().unwrap().disabled);
    assert_eq!(stored(&h, "gh").await.as_ref(), Some(&before), "enable");

    // (a) Route PUT changing description, upstream and egress.
    let mut body = upstream_body("https://b.example");
    body["description"] = json!("changed");
    body["egress"] = json!("proxied");
    put_tool(&h, "gh", body).await.assert_status_ok();
    let row = registrations.get("gh").await.unwrap().unwrap();
    assert_eq!(
        (row.description.as_str(), row.upstream.as_str(), row.egress),
        ("changed", "https://b.example", EgressMode::Proxied)
    );
    assert_eq!(stored(&h, "gh").await.as_ref(), Some(&before), "route PUT");

    // (c) Key rotation through tool set-key, twice.
    for value in ["synthetic-key-one", "synthetic-key-two"] {
        h.op_req(Method::PUT, "/tools/gh/credential")
            .json(&json!({ "value": value }))
            .await
            .assert_status_ok();
    }
    let row = registrations.get("gh").await.unwrap().unwrap();
    assert!(matches!(row.auth, AuthSpec::StoredBearer { .. }));
    assert_eq!(stored(&h, "gh").await.as_ref(), Some(&before), "set-key");

    // (d) Backend switch (ADR-0004), there and back.
    let backends = BackendRepository::new(h.pool.clone());
    backends
        .put(&RouteBackend {
            route: "gh".into(),
            name: "alt".into(),
            upstream: "https://c.example".into(),
            egress: EgressMode::Direct,
            upstream_ca_pem: None,
            auth: AuthSpec::None,
            broker: None,
            created_at: 0,
            updated_at: 0,
        })
        .await
        .unwrap();
    backends
        .switch("gh", "alt", backends.revision("gh").await.unwrap())
        .await
        .unwrap();
    let row = registrations.get("gh").await.unwrap().unwrap();
    assert_eq!(row.upstream, "https://c.example", "the switch did happen");
    assert_eq!(stored(&h, "gh").await.as_ref(), Some(&before), "switch");
    backends
        .switch(
            "gh",
            agent_locksmith::registrations::backends::PRIMARY,
            backends.revision("gh").await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        stored(&h, "gh").await.as_ref(),
        Some(&before),
        "switch back"
    );
    assert_eq!(
        policies.get("gh").await.unwrap(),
        Some(StoredRoutePolicy::Valid(fenced_policy()))
    );
}

#[tokio::test]
async fn protocol_change_refused_while_policy_present() {
    let h = setup().await;
    put_tool(&h, "gh", upstream_body("https://a.example"))
        .await
        .assert_status_ok();
    let policies = RoutePolicyRepository::new(h.pool.clone());
    policies.set("gh", &checks_policy()).await.unwrap();
    let before = stored(&h, "gh").await.unwrap();
    let native = json!({
        "upstream": "https://example.com/mcp", "auth": { "kind": "none" },
        "egress": "direct", "protocol": "mcp_streamable_http",
        "mcp": { "protocol_version": "2025-11-25" }
    });
    let r = put_tool(&h, "gh", native.clone()).await;
    assert_eq!(r.status_code(), 409);
    assert_eq!(code(&r), "request_policy_present");
    assert_eq!(r.json::<Value>()["error"]["type"], "conflict");
    let got: Value = h.op_req(Method::GET, "/tools/gh").await.json();
    assert_eq!(got["protocol"], "http");
    assert_eq!(got["upstream"], "https://a.example");
    assert_eq!(stored(&h, "gh").await.as_ref(), Some(&before));

    // An http-to-http PUT still works while the policy exists.
    put_tool(&h, "gh", upstream_body("https://a2.example"))
        .await
        .assert_status_ok();

    assert!(policies.clear("gh").await.unwrap());
    put_tool(&h, "gh", native).await.assert_status_ok();
    let got: Value = h.op_req(Method::GET, "/tools/gh").await.json();
    assert_eq!(got["protocol"], "mcp_streamable_http");
    // Now native, the route takes no policy.
    assert!(matches!(
        policies.set("gh", &checks_policy()).await,
        Err(RoutePolicyError::Unsupported)
    ));
}

#[tokio::test]
async fn deleting_the_route_removes_its_policy() {
    let h = setup().await;
    put_tool(&h, "gh", upstream_body("https://a.example"))
        .await
        .assert_status_ok();
    let policies = RoutePolicyRepository::new(h.pool.clone());
    policies.set("gh", &checks_policy()).await.unwrap();
    h.op_req(Method::DELETE, "/tools/gh")
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM route_request_policies WHERE registration = ?")
            .bind("gh")
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(count, 0);
    put_tool(&h, "gh", upstream_body("https://a.example"))
        .await
        .assert_status_ok();
    assert_eq!(policies.get("gh").await.unwrap(), None);
    assert_eq!(stored(&h, "gh").await, None);
}

#[tokio::test]
async fn set_and_clear_refuse_unsupported_targets() {
    let h = setup().await;
    h.op_req(Method::PUT, "/infra/scanner")
        .json(&upstream_body("https://example.com"))
        .await
        .assert_status_ok();
    put_tool(
        &h,
        "native",
        json!({
            "upstream": "https://example.com/mcp", "auth": { "kind": "none" },
            "egress": "direct", "protocol": "mcp_streamable_http",
            "mcp": { "protocol_version": "2025-11-25" }
        }),
    )
    .await
    .assert_status_ok();
    h.put_model("m", {
        let mut b = upstream_body("https://m.example");
        b["auth"] = json!({ "kind": "bearer", "env_var": "M_KEY" });
        b
    })
    .await
    .assert_status_ok();
    let policies = RoutePolicyRepository::new(h.pool.clone());
    let p = checks_policy();
    assert!(matches!(
        policies.set("missing", &p).await,
        Err(RoutePolicyError::UnknownName)
    ));
    assert!(matches!(
        policies.clear("missing").await,
        Err(RoutePolicyError::UnknownName)
    ));
    for route in ["scanner", "native"] {
        assert!(
            matches!(
                policies.set(route, &p).await,
                Err(RoutePolicyError::Unsupported)
            ),
            "{route}"
        );
        assert!(
            matches!(
                policies.clear(route).await,
                Err(RoutePolicyError::Unsupported)
            ),
            "{route}"
        );
    }
    // A model route takes a policy like a tool route.
    policies.set("m", &p).await.unwrap();
    // set re-validates: an invalid policy is refused and nothing changes.
    let before = stored(&h, "m").await;
    for bad in [
        RequestPolicy {
            allow: vec![],
            deny: vec![],
        },
        RequestPolicy {
            allow: vec![rule(&["GET"], "/repos//x")],
            deny: vec![],
        },
        RequestPolicy {
            allow: vec![rule(&["TRACE"], "/x")],
            deny: vec![],
        },
    ] {
        assert!(matches!(
            policies.set("m", &bad).await,
            Err(RoutePolicyError::InvalidPolicy)
        ));
    }
    assert_eq!(stored(&h, "m").await, before);
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM route_request_policies")
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(total, 1, "only the model route holds a policy");
    // Clearing twice: the second reports nothing removed.
    assert!(policies.clear("m").await.unwrap());
    assert!(!policies.clear("m").await.unwrap());
}

#[tokio::test]
async fn invalid_stored_value_reads_as_invalid() {
    let h = setup().await;
    put_tool(&h, "gh", upstream_body("https://a.example"))
        .await
        .assert_status_ok();
    let policies = RoutePolicyRepository::new(h.pool.clone());
    policies.set("gh", &checks_policy()).await.unwrap();
    for raw in ["{\"allow\":[]}", "not json", "{\"allow\":[],\"extra\":1}"] {
        sqlx::query("UPDATE route_request_policies SET policy = ? WHERE registration = 'gh'")
            .bind(raw)
            .execute(&h.pool)
            .await
            .unwrap();
        assert_eq!(
            policies.get("gh").await.unwrap(),
            Some(StoredRoutePolicy::Invalid),
            "{raw}"
        );
    }
}

/// The database file behind the harness pool.
async fn db_path(h: &H) -> String {
    sqlx::query_scalar("SELECT file FROM pragma_database_list WHERE name = 'main'")
        .fetch_one(&h.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn interrupted_write_leaves_old_or_new_never_partial() {
    let h = setup().await;
    put_tool(&h, "gh", upstream_body("https://a.example"))
        .await
        .assert_status_ok();
    let policies = RoutePolicyRepository::new(h.pool.clone());
    policies.set("gh", &checks_policy()).await.unwrap();
    let old = stored(&h, "gh").await.unwrap();
    let new = serde_json::to_string(&fenced_policy()).unwrap();

    // A competing writer takes the write lock and leaves a partial value
    // in its own uncommitted transaction.
    let mut competitor = h.pool.acquire().await.unwrap();
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *competitor)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE route_request_policies SET policy = '{\"allow\":' WHERE registration = 'gh'",
    )
    .execute(&mut *competitor)
    .await
    .unwrap();

    // 1. A repository on a short busy timeout gives up with Busy.
    let path = db_path(&h).await;
    let impatient = sqlx::SqlitePool::connect_with(
        SqliteConnectOptions::new()
            .filename(&path)
            .foreign_keys(true)
            .busy_timeout(Duration::from_millis(100)),
    )
    .await
    .unwrap();
    assert!(matches!(
        RoutePolicyRepository::new(impatient.clone())
            .set("gh", &fenced_policy())
            .await,
        Err(RoutePolicyError::Busy)
    ));
    assert_eq!(
        stored(&h, "gh").await.as_ref(),
        Some(&old),
        "busy: old value"
    );

    // 2. The daemon's pool (5 s busy timeout) waits for the lock.
    let waiting = {
        let policies = policies.clone();
        tokio::spawn(async move { policies.set("gh", &fenced_policy()).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waiting.is_finished(), "the set waits for the write lock");
    assert_eq!(
        stored(&h, "gh").await.as_ref(),
        Some(&old),
        "readers never see the competitor's partial value"
    );
    // The competitor is interrupted: its transaction rolls back.
    sqlx::query("ROLLBACK")
        .execute(&mut *competitor)
        .await
        .unwrap();
    drop(competitor);
    tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(stored(&h, "gh").await.as_ref(), Some(&new), "new value");
    assert_eq!(
        policies.get("gh").await.unwrap(),
        Some(StoredRoutePolicy::Valid(fenced_policy()))
    );
    impatient.close().await;
}
