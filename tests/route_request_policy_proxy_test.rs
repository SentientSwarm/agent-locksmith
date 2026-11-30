//! AGENT-412 (F-005) — the proxy enforces a route's request policy at
//! admission (spec Choices C5, C6, C8, C9).
//!
//! A request outside the policy gets 403 `request_not_allowed` with one
//! `request_policy_denied` security audit row and one Info operational-log
//! line, and the upstream receives nothing. The check runs before the rate
//! limit and before any credential is resolved. A route without a policy
//! behaves as before. Requests go through the agent router itself
//! (`oneshot`), so raw paths reach it exactly as written.

#[path = "support/broker.rs"]
mod broker;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use broker::{H, setup, upstream_body};
use serde_json::{Value, json};
use tower::ServiceExt;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A query string no audit row or log line may carry.
const QUERY_SECRET: &str = "qsecret-7f3a";

fn policy() -> Value {
    json!({
        "allow": [
            { "methods": ["GET", "HEAD"], "path": "/items/*" },
            { "methods": ["*"], "path": "/admin/**" }
        ],
        "deny": [{ "methods": ["DELETE"], "path": "/admin/**" }]
    })
}

async fn upstream() -> MockServer {
    let up = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&up)
        .await;
    up
}

/// A None-bound model route `pol` on `up`, granted to the harness agent,
/// with the test policy.
async fn route(h: &H, up: &MockServer) {
    h.put_model("pol", upstream_body(&up.uri()))
        .await
        .assert_status_ok();
    h.grant(&["pol"]).await;
    h.bind("pol", json!({ "kind": "none" }))
        .await
        .assert_status_ok();
    set_policy(h, "pol").await;
}

async fn set_policy(h: &H, name: &str) {
    h.op_req(Method::PUT, &format!("/models/{name}/request-policy"))
        .json(&policy())
        .await
        .assert_status_ok();
}

/// Send one request through the agent router; returns status and body.
async fn send(h: &H, method: &str, uri: &str, header: Option<(&str, &str)>) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", &h.agent_bearer);
    if let Some((k, v)) = header {
        req = req.header(k, v);
    }
    let resp = h
        .agent_app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or(Value::String(String::from_utf8_lossy(&bytes).into_owned())),
    )
}

async fn sent(up: &MockServer) -> usize {
    up.received_requests().await.unwrap().len()
}

/// Every `request_policy_denied` audit row: `(event_class, decision, status,
/// tool, agent_public_id, path, details)`.
type AuditRow = (
    String,
    String,
    Option<i64>,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
);

async fn denials(h: &H) -> Vec<AuditRow> {
    sqlx::query_as(
        "SELECT event_class, decision, status, tool, agent_public_id, path, details \
         FROM audit WHERE event = 'request_policy_denied' ORDER BY id",
    )
    .fetch_all(&h.pool)
    .await
    .unwrap()
}

/// Proxy operational-log rows for `event`, read through
/// `GET /admin/operator/logs`, waiting for the async drain to deliver `n`.
async fn logs(h: &H, event: &str, n: usize) -> Vec<Value> {
    for _ in 0..200 {
        let body: Value = h
            .op_req(Method::GET, "/logs?component=proxy&limit=1000")
            .await
            .json();
        let rows: Vec<Value> = body["logs"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["event"] == event)
            .cloned()
            .collect();
        if rows.len() >= n {
            return rows;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("fewer than {n} {event} operational-log rows");
}

/// Refused requests on a policy route: `(method, uri, header, reason)`.
/// `(method, uri, extra header, expected reason)`.
type Refused = (
    &'static str,
    String,
    Option<(&'static str, &'static str)>,
    &'static str,
);

fn refusals() -> Vec<Refused> {
    let r = "/api/pol";
    let q = format!("?token={QUERY_SECRET}");
    vec![
        ("DELETE", format!("{r}/admin/x"), None, "denied_by_rule"),
        (
            "DELETE",
            format!("{r}/admin/x/y{q}"),
            None,
            "denied_by_rule",
        ),
        ("POST", format!("{r}/items/1"), None, "not_allowed"),
        ("GET", format!("{r}/other/1{q}"), None, "not_allowed"),
        ("GET", format!("{r}/items/1/extra"), None, "not_allowed"),
        ("GET", format!("{r}/items"), None, "not_allowed"),
        ("OPTIONS", format!("{r}/items/1"), None, "not_allowed"),
        ("TRACE", format!("{r}/admin/x"), None, "not_allowed"),
        ("GET", format!("{r}/items/%31"), None, "path_not_canonical"),
        (
            "GET",
            format!("{r}/items/1%2F..%2F..%2Fadmin"),
            None,
            "path_not_canonical",
        ),
        ("GET", format!("{r}/items/./1"), None, "path_not_canonical"),
        (
            "GET",
            format!("{r}/admin/../items/1"),
            None,
            "path_not_canonical",
        ),
        ("GET", format!("{r}/items//1"), None, "path_not_canonical"),
        ("GET", format!("{r}/items/1/"), None, "path_not_canonical"),
        ("GET", r.to_string(), None, "path_not_canonical"),
        ("GET", format!("{r}/"), None, "path_not_canonical"),
        (
            "GET",
            format!("{r}?{QUERY_SECRET}"),
            None,
            "path_not_canonical",
        ),
        (
            "GET",
            format!("{r}/items/1"),
            Some(("X-HTTP-Method-Override", "DELETE")),
            "method_override_header",
        ),
        (
            "GET",
            format!("{r}/items/1"),
            Some(("X-HTTP-Method", "DELETE")),
            "method_override_header",
        ),
        (
            "POST",
            format!("{r}/admin/x"),
            Some(("X-Method-Override", "DELETE")),
            "method_override_header",
        ),
        // CGI-style servers fold `_` and `-` into the same variable, so the
        // underscore spelling overrides the method just the same.
        (
            "GET",
            format!("{r}/items/1"),
            Some(("X_HTTP_Method_Override", "DELETE")),
            "method_override_header",
        ),
        (
            "GET",
            format!("{r}/items/1"),
            Some(("x_http-method", "DELETE")),
            "method_override_header",
        ),
    ]
}

#[tokio::test]
async fn refused_requests_get_403_audit_and_log_and_send_nothing() {
    let h = setup().await;
    let up = upstream().await;
    route(&h, &up).await;
    let cases = refusals();
    for (i, (method, uri, header, reason)) in cases.iter().enumerate() {
        let (status, body) = send(&h, method, uri, *header).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {body}");
        assert_eq!(
            body["error"]["type"], "authorization_error",
            "{method} {uri}"
        );
        assert_eq!(
            body["error"]["code"], "request_not_allowed",
            "{method} {uri}"
        );
        assert_eq!(sent(&up).await, 0, "{method} {uri} reached the upstream");
        let rows = denials(&h).await;
        assert_eq!(rows.len(), i + 1, "{method} {uri}: one audit row each");
        let (class, decision, st, tool, agent, path, details) = rows.last().unwrap();
        assert_eq!(class, "security");
        assert_eq!(decision, "denied");
        assert_eq!(*st, Some(403));
        assert_eq!(tool.as_deref(), Some("pol"));
        assert_eq!(agent.as_deref(), Some(h.pid.as_str()));
        assert!(!path.clone().unwrap_or_default().contains('?'));
        let details: Value = serde_json::from_str(details).unwrap();
        assert_eq!(details, json!({ "reason": reason }), "{method} {uri}");
    }
    let lines = logs(&h, "request_policy_denied", cases.len()).await;
    assert_eq!(lines.len(), cases.len());
    for (line, (method, _, _, reason)) in lines.iter().rev().zip(&cases) {
        assert_eq!(line["level"], "info");
        assert_eq!(line["component"], "proxy");
        let fields: Value = match &line["fields"] {
            Value::String(s) => serde_json::from_str(s).unwrap(),
            v => v.clone(),
        };
        assert_eq!(
            fields,
            json!({ "route": "pol", "method": method, "reason": reason })
        );
    }
    // Neither stream carries the query string or the agent's token.
    let token = h.agent_bearer.trim_start_matches("Bearer ");
    let audit_text = format!("{:?}", denials(&h).await);
    let log_text = format!("{lines:?}");
    for text in [&audit_text, &log_text] {
        assert!(!text.contains(QUERY_SECRET));
        assert!(!text.contains(token));
        assert!(!text.contains(token.split('.').nth(1).unwrap()));
    }
}

#[tokio::test]
async fn allowed_requests_reach_the_upstream_with_their_query() {
    let h = setup().await;
    let up = upstream().await;
    route(&h, &up).await;
    for (method, uri) in [
        ("GET", "/api/pol/items/1"),
        ("HEAD", "/api/pol/items/abc-1.2_x~"),
        ("GET", "/api/pol/items/1?page=2&q=a%20b"),
        ("POST", "/api/pol/admin/x/y/z"),
        ("GET", "/api/pol/admin"),
    ] {
        let before = sent(&up).await;
        let (status, body) = send(&h, method, uri, None).await;
        assert_eq!(status, StatusCode::OK, "{method} {uri}: {body}");
        let got = up.received_requests().await.unwrap();
        assert_eq!(got.len(), before + 1);
        let last = got.last().unwrap();
        let want = uri.trim_start_matches("/api/pol");
        let (path, query) = want.split_once('?').unwrap_or((want, ""));
        assert_eq!(last.url.path(), path);
        assert_eq!(last.url.query().unwrap_or(""), query);
    }
    assert!(denials(&h).await.is_empty());
}

/// C9: the policy runs before credential resolution. A stored-custody
/// (broker) route whose sealed key is gone answers an allowed request 503
/// `credential_unresolved`, but a refused one 403 `request_not_allowed`.
#[tokio::test]
async fn the_policy_is_checked_before_the_credential() {
    let h = setup().await;
    let up = upstream().await;
    let mut body = broker::broker_body(&up.uri(), json!({}));
    body["auth"] = json!({ "kind": "none" });
    h.put_model("pol", body).await.assert_status_ok();
    h.seal("pol", "broker-key-f005").await;
    h.grant(&["pol"]).await;
    h.bind("pol", json!({ "kind": "broker" }))
        .await
        .assert_status_ok();
    set_policy(&h, "pol").await;
    sqlx::query("UPDATE credential_secrets SET tombstoned_at = unixepoch()")
        .execute(&h.pool)
        .await
        .unwrap();
    let (status, allowed) = send(&h, "GET", "/api/pol/items/1", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(allowed["error"]["code"], "credential_unresolved");
    let (status, refused) = send(&h, "POST", "/api/pol/items/1", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(refused["error"]["code"], "request_not_allowed");
    assert_eq!(sent(&up).await, 0);
    let text = format!(
        "{:?}{:?}",
        denials(&h).await,
        logs(&h, "request_policy_denied", 1).await
    );
    assert!(!text.contains("broker-key-f005"));
}

/// C9: refused requests don't use rate-limit budget. With one request a
/// minute, ten refusals and then an allowed request: the allowed one is 200.
#[tokio::test]
async fn refusals_do_not_use_the_rate_limit() {
    let h = setup().await;
    let up = upstream().await;
    route(&h, &up).await;
    h.op_req(Method::PUT, "/rate-limits/pol")
        .json(&json!({ "requests_per_minute": 1 }))
        .await
        .assert_status_ok();
    for _ in 0..10 {
        let (status, body) = send(&h, "POST", "/api/pol/items/1", None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"]["code"], "request_not_allowed");
    }
    let (status, body) = send(&h, "GET", "/api/pol/items/1", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(sent(&up).await, 1);
    // The limit still applies to allowed requests.
    let (status, _) = send(&h, "GET", "/api/pol/items/2", None).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

/// No policy: the same requests reach the upstream as they did before.
#[tokio::test]
async fn a_route_without_a_policy_is_unchanged() {
    let h = setup().await;
    let (pol_up, open_up) = (upstream().await, upstream().await);
    for (name, up) in [("pol", &pol_up), ("open", &open_up)] {
        h.put_model(name, upstream_body(&up.uri()))
            .await
            .assert_status_ok();
    }
    h.grant(&["pol", "open"]).await;
    for name in ["pol", "open"] {
        h.bind(name, json!({ "kind": "none" }))
            .await
            .assert_status_ok();
    }
    set_policy(&h, "pol").await;
    let mut expected = 0;
    for (method, uri, header) in [
        ("POST", "/api/open/items/1", None),
        ("DELETE", "/api/open/admin/x", None),
        ("GET", "/api/open/items/%31", None),
        ("GET", "/api/open/items/1/", None),
        ("GET", "/api/open", None),
        ("GET", "/api/open/", None),
        (
            "GET",
            "/api/open/items/1",
            Some(("X-HTTP-Method-Override", "DELETE")),
        ),
    ] {
        let (status, body) = send(&h, method, uri, header).await;
        assert_eq!(status, StatusCode::OK, "{method} {uri}: {body}");
        expected += 1;
        assert_eq!(sent(&open_up).await, expected);
    }
    let got = open_up.received_requests().await.unwrap();
    assert_eq!(got[0].method.as_str(), "POST");
    assert_eq!(got[0].url.path(), "/items/1");
    assert!(
        got.last()
            .unwrap()
            .headers
            .contains_key("x-http-method-override")
    );
    assert!(denials(&h).await.is_empty());
    assert_eq!(sent(&pol_up).await, 0);
}

/// C9: the route policy refuses before a binding method policy, and both
/// must allow. With the route allowing everything, the binding policy still
/// refuses on its own terms.
#[tokio::test]
async fn the_route_policy_refuses_before_the_binding_method_policy() {
    let h = setup().await;
    let up = upstream().await;
    route(&h, &up).await;
    h.op_req(
        Method::PUT,
        &format!("/agents/{}/credentials/pol/method-policy", h.pid),
    )
    .json(&json!({ "allow": ["items"], "deny": [] }))
    .await
    .assert_status_ok();
    let (status, body) = send(&h, "POST", "/api/pol/items/1", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "request_not_allowed");
    let (status, body) = send(&h, "POST", "/api/pol/admin/x", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "method_not_allowed");
    assert_eq!(sent(&up).await, 0);
}
