//! AGENT-412 (F-003) — operators set, show and clear a route's request
//! policy live through the admin API:
//! `PUT`/`GET`/`DELETE /admin/operator/{tools,models}/{name}/request-policy`
//! (spec Choices C15).
//!
//! Drives the real operator router (bearer middleware, error envelope) over
//! one SQLite substrate. Proves the round trip on tools and models; every
//! refusal (each F-001 invalid shape, an unknown field, unknown route, wrong
//! kind, infra under `/tools`, a native MCP route, no operator credential)
//! answers its envelope and stores nothing; and every write that finds the
//! route leaves exactly one `request_policy_changed` operator audit row.

#[path = "support/broker.rs"]
mod broker;

use axum::http::Method;
use broker::{H, setup, upstream_body};
use serde_json::{Value, json};

const CHECKS: &str = "/repos/example-org/*/commits/*/check-runs";

fn checks_body() -> Value {
    json!({ "allow": [{ "methods": ["GET", "HEAD"], "path": CHECKS }] })
}

/// The policy as the API echoes it (`deny` defaults to empty).
fn checks_echo() -> Value {
    json!({ "allow": [{ "methods": ["GET", "HEAD"], "path": CHECKS }], "deny": [] })
}

fn envelope(r: &axum_test::TestResponse) -> (String, String) {
    let v: Value = r.json();
    (
        v["error"]["type"].as_str().unwrap_or_default().into(),
        v["error"]["code"].as_str().unwrap_or_default().into(),
    )
}

async fn stored_count(h: &H) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM route_request_policies")
        .fetch_one(&h.pool)
        .await
        .unwrap()
}

/// One audit row: `(decision, tool, details, operator_name)`.
type Row<D> = (String, Option<String>, D, Option<String>);

/// Every policy audit row, oldest first.
async fn audit_rows(h: &H) -> Vec<Row<Value>> {
    let rows: Vec<Row<Option<String>>> = sqlx::query_as(
        "SELECT decision, tool, details, operator_name FROM audit \
         WHERE event = 'request_policy_changed' ORDER BY id",
    )
    .fetch_all(&h.pool)
    .await
    .unwrap();
    rows.into_iter()
        .map(|(d, t, details, op)| {
            let details = details
                .map(|s| serde_json::from_str(&s).unwrap())
                .unwrap_or(Value::Null);
            (d, t, details, op)
        })
        .collect()
}

async fn routes(h: &H) {
    h.op_req(Method::PUT, "/tools/gh-checks")
        .json(&upstream_body("https://api.github.example"))
        .await
        .assert_status_ok();
    h.put_model("m", {
        let mut b = upstream_body("https://m.example");
        b["auth"] = json!({ "kind": "bearer", "env_var": "M_KEY" });
        b
    })
    .await
    .assert_status_ok();
    h.op_req(Method::PUT, "/infra/scanner")
        .json(&upstream_body("https://scanner.example"))
        .await
        .assert_status_ok();
    h.op_req(Method::PUT, "/tools/native")
        .json(&json!({
            "upstream": "https://example.com/mcp", "auth": { "kind": "none" },
            "egress": "direct", "protocol": "mcp_streamable_http",
            "mcp": { "protocol_version": "2025-11-25" }
        }))
        .await
        .assert_status_ok();
}

#[tokio::test]
async fn put_get_delete_round_trip_on_tools_and_models() {
    let h = setup().await;
    routes(&h).await;
    for (kind, name) in [("tools", "gh-checks"), ("models", "m")] {
        let path = format!("/{kind}/{name}/request-policy");
        let r = h.op_req(Method::PUT, &path).json(&checks_body()).await;
        r.assert_status_ok();
        assert_eq!(
            r.json::<Value>(),
            json!({ "registration": name, "request_policy": checks_echo() })
        );
        let r = h.op_req(Method::GET, &path).await;
        r.assert_status_ok();
        assert_eq!(
            r.json::<Value>(),
            json!({ "registration": name, "request_policy": checks_echo() })
        );
        let r = h.op_req(Method::DELETE, &path).await;
        r.assert_status_ok();
        assert_eq!(
            r.json::<Value>(),
            json!({ "registration": name, "request_policy": null })
        );
        let r = h.op_req(Method::GET, &path).await;
        r.assert_status_ok();
        assert_eq!(
            r.json::<Value>(),
            json!({ "registration": name, "request_policy": null })
        );
    }
    assert_eq!(stored_count(&h).await, 0);

    // A second PUT replaces the whole policy, deny rules included.
    let fenced = json!({
        "allow": [{ "methods": ["*"], "path": "/**" }],
        "deny": [{ "methods": ["DELETE"], "path": "/**" },
                 { "methods": ["*"], "path": "/repos/*/*/hooks/**" }]
    });
    let path = "/tools/gh-checks/request-policy";
    h.op_req(Method::PUT, path)
        .json(&checks_body())
        .await
        .assert_status_ok();
    h.op_req(Method::PUT, path)
        .json(&fenced)
        .await
        .assert_status_ok();
    let got: Value = h.op_req(Method::GET, path).await.json();
    assert_eq!(got["request_policy"], fenced);

    // Audit: one allowed row per successful write, with the rules or null.
    let rows = audit_rows(&h).await;
    assert_eq!(rows.len(), 6, "{rows:?}");
    for (decision, _, details, op) in &rows {
        assert_eq!(decision, "allowed");
        assert_eq!(op.as_deref(), Some("alice"));
        assert!(details.get("code").is_none(), "{details}");
    }
    assert_eq!(rows[0].1.as_deref(), Some("gh-checks"));
    assert_eq!(rows[0].2["request_policy"], checks_echo());
    assert_eq!(rows[1].1.as_deref(), Some("gh-checks"));
    assert_eq!(rows[1].2["request_policy"], Value::Null);
    assert_eq!(rows[2].1.as_deref(), Some("m"));
    assert_eq!(rows[3].1.as_deref(), Some("m"));
    assert_eq!(rows[3].2["request_policy"], Value::Null);
    assert_eq!(rows[5].2["request_policy"], fenced);
}

#[tokio::test]
async fn invalid_bodies_are_refused_and_nothing_is_stored() {
    let h = setup().await;
    routes(&h).await;
    let rule = |m: Value, p: &str| json!({ "methods": m, "path": p });
    let allow = |r: Value| json!({ "allow": [r] });
    let many: Vec<Value> = (0..65)
        .map(|i| rule(json!(["GET"]), &format!("/r{i}")))
        .collect();
    let bad: Vec<(&str, Value)> = vec![
        ("empty allow", json!({ "allow": [] })),
        ("missing allow", json!({ "deny": [] })),
        ("65 rules", json!({ "allow": many })),
        ("lower-case method", allow(rule(json!(["get"]), "/repos/x"))),
        ("TRACE", allow(rule(json!(["TRACE"]), "/repos/x"))),
        (
            "star plus GET",
            allow(rule(json!(["*", "GET"]), "/repos/x")),
        ),
        ("relative path", allow(rule(json!(["GET"]), "repos/x"))),
        ("empty segment", allow(rule(json!(["GET"]), "/repos//x"))),
        ("trailing slash", allow(rule(json!(["GET"]), "/repos/x/"))),
        ("dot", allow(rule(json!(["GET"]), "/repos/./x"))),
        ("dot-dot", allow(rule(json!(["GET"]), "/repos/../x"))),
        ("partial wildcard", allow(rule(json!(["GET"]), "/repos/x*"))),
        ("mid **", allow(rule(json!(["GET"]), "/repos/**/x"))),
        ("percent", allow(rule(json!(["GET"]), "/repos/%2e"))),
        ("space", allow(rule(json!(["GET"]), "/repos/a b"))),
        (
            "513 bytes",
            allow(rule(json!(["GET"]), &format!("/{}", "a".repeat(512)))),
        ),
        ("33 segments", allow(rule(json!(["GET"]), &"/a".repeat(33)))),
        (
            "unknown top-level field",
            json!({ "allow": [rule(json!(["GET"]), "/x")], "audit": true }),
        ),
        (
            "unknown rule field",
            json!({ "allow": [{ "methods": ["GET"], "path": "/x", "query": "a" }] }),
        ),
        ("not an object", json!(["GET /x"])),
    ];
    for (name, body) in &bad {
        let r = h
            .op_req(Method::PUT, "/tools/gh-checks/request-policy")
            .json(body)
            .await;
        assert_eq!(r.status_code(), 400, "{name}");
        assert_eq!(
            envelope(&r),
            ("bad_request".into(), "invalid_request_policy".into()),
            "{name}"
        );
    }
    // Not JSON at all.
    let r = h
        .op_req(Method::PUT, "/tools/gh-checks/request-policy")
        .text("allow GET /x")
        .await;
    assert_eq!(r.status_code(), 400);
    assert_eq!(envelope(&r).1, "invalid_request_policy");
    assert_eq!(stored_count(&h).await, 0);

    // Each refused write after the route was found: one denied audit row.
    let rows = audit_rows(&h).await;
    assert_eq!(rows.len(), bad.len() + 1);
    for (decision, tool, details, _) in &rows {
        assert_eq!(decision, "denied");
        assert_eq!(tool.as_deref(), Some("gh-checks"));
        assert_eq!(details["code"], "invalid_request_policy");
        assert_eq!(details["request_policy"], Value::Null);
    }

    // A refused write leaves an existing policy as it was.
    h.op_req(Method::PUT, "/tools/gh-checks/request-policy")
        .json(&checks_body())
        .await
        .assert_status_ok();
    let r = h
        .op_req(Method::PUT, "/tools/gh-checks/request-policy")
        .json(&json!({ "allow": [] }))
        .await;
    assert_eq!(r.status_code(), 400);
    let got: Value = h
        .op_req(Method::GET, "/tools/gh-checks/request-policy")
        .await
        .json();
    assert_eq!(got["request_policy"], checks_echo());
}

#[tokio::test]
async fn route_refusals_answer_their_envelope_and_store_nothing() {
    let h = setup().await;
    routes(&h).await;
    let cases: Vec<(&str, u16, &str, &str, bool)> = vec![
        // (path, status, type, code, audited)
        (
            "/tools/missing/request-policy",
            404,
            "not_found",
            "unknown_name",
            false,
        ),
        (
            "/models/missing/request-policy",
            404,
            "not_found",
            "unknown_name",
            false,
        ),
        (
            "/tools/m/request-policy",
            409,
            "conflict",
            "wrong_kind",
            true,
        ),
        (
            "/models/gh-checks/request-policy",
            409,
            "conflict",
            "wrong_kind",
            true,
        ),
        (
            "/tools/scanner/request-policy",
            409,
            "conflict",
            "wrong_kind",
            true,
        ),
        (
            "/tools/native/request-policy",
            400,
            "bad_request",
            "request_policy_unsupported",
            true,
        ),
    ];
    let mut audited = 0;
    for (path, status, type_, code, is_audited) in &cases {
        for m in [Method::PUT, Method::DELETE, Method::GET] {
            let req = h.op_req(m.clone(), path);
            let r = if m == Method::PUT {
                req.json(&checks_body()).await
            } else {
                req.await
            };
            assert_eq!(r.status_code(), *status, "{m} {path}");
            assert_eq!(
                envelope(&r),
                (type_.to_string(), code.to_string()),
                "{m} {path}"
            );
            if *is_audited && m != Method::GET {
                audited += 1;
            }
        }
    }
    // No infra route exists for request policies at all.
    let r = h
        .op_req(Method::PUT, "/infra/scanner/request-policy")
        .json(&checks_body())
        .await;
    assert_eq!(r.status_code(), 404);
    assert_eq!(stored_count(&h).await, 0);

    let rows = audit_rows(&h).await;
    assert_eq!(rows.len(), audited, "{rows:?}");
    for (decision, _, details, _) in &rows {
        assert_eq!(decision, "denied");
        assert!(
            ["wrong_kind", "request_policy_unsupported"]
                .contains(&details["code"].as_str().unwrap()),
            "{details}"
        );
    }
    // A refused PUT records the policy it tried to write only once parsed.
    let native: Vec<_> = rows
        .iter()
        .filter(|r| r.1.as_deref() == Some("native"))
        .collect();
    assert_eq!(native.len(), 2);
    assert_eq!(native[0].2["request_policy"], checks_echo());
    assert_eq!(native[1].2["request_policy"], Value::Null);
}

#[tokio::test]
async fn no_operator_credential_is_401_and_unaudited() {
    let h = setup().await;
    routes(&h).await;
    for m in [Method::PUT, Method::GET, Method::DELETE] {
        let path = "/admin/operator/tools/gh-checks/request-policy";
        let anon = h.admin.method(m.clone(), path);
        let r = if m == Method::PUT {
            anon.json(&checks_body()).await
        } else {
            anon.await
        };
        assert_eq!(r.status_code(), 401, "{m}");
        // An agent's bearer is not an operator credential either.
        let agent = h
            .admin
            .method(m.clone(), path)
            .add_header("authorization", &h.agent_bearer);
        let r = if m == Method::PUT {
            agent.json(&checks_body()).await
        } else {
            agent.await
        };
        assert_eq!(r.status_code(), 401, "{m} agent bearer");
    }
    assert_eq!(stored_count(&h).await, 0);
    assert!(audit_rows(&h).await.is_empty());
}

#[tokio::test]
async fn an_invalid_stored_policy_is_shown_as_invalid_and_can_be_cleared() {
    let h = setup().await;
    routes(&h).await;
    h.op_req(Method::PUT, "/tools/gh-checks/request-policy")
        .json(&checks_body())
        .await
        .assert_status_ok();
    sqlx::query("UPDATE route_request_policies SET policy = 'not json'")
        .execute(&h.pool)
        .await
        .unwrap();
    let got: Value = h
        .op_req(Method::GET, "/tools/gh-checks/request-policy")
        .await
        .json();
    assert_eq!(
        got,
        json!({ "registration": "gh-checks", "request_policy": null, "request_policy_invalid": true })
    );
    h.op_req(Method::DELETE, "/tools/gh-checks/request-policy")
        .await
        .assert_status_ok();
    assert_eq!(stored_count(&h).await, 0);
}
