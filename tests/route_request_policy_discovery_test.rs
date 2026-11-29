//! AGENT-412 (F-008) — agents learn a route's request policy from
//! Locksmith (spec Choice C13).
//!
//! `/tools` and `/models` add `request_policy: {allow, deny}` to each HTTP
//! entry whose route has a valid policy, and the personalized `/skill`
//! renders "Allowed requests" / "Refused requests" lists under the HTTP
//! connections table. Routes without a policy carry no `request_policy` key,
//! operator text renders as escaped text, and an unauthenticated `/skill`
//! names no route or rule.

#[path = "support/broker.rs"]
mod broker;

use axum::http::Method;
use broker::{H, setup, upstream_body};
use serde_json::{Value, json};

const CHECKS_DESC: &str = "Read check runs; use a commit SHA";
/// Description with table, code-span and line-break characters.
const ODD_DESC: &str = "fenced | route `x`\n| injected | row |";

fn checks_policy() -> Value {
    json!({
        "allow": [
            { "methods": ["GET", "HEAD"], "path": "/repos/acme/*/commits/*/check-runs" },
            { "methods": ["GET", "HEAD"], "path": "/repos/acme/*/check-suites/*" }
        ],
        "deny": []
    })
}

fn fence_policy() -> Value {
    json!({
        "allow": [{ "methods": ["*"], "path": "/**" }],
        "deny": [
            { "methods": ["DELETE"], "path": "/**" },
            { "methods": ["*"], "path": "/repos/*/*/hooks/**" }
        ]
    })
}

/// Tools `checks-acme` (allow only), `fenced` (allow + deny, odd
/// description) and `plain` (no policy), and model `mpol` (policy), all
/// granted to the agent. `/skill` lists tool connections only.
async fn routes(h: &H) {
    for (name, desc) in [
        ("checks-acme", CHECKS_DESC),
        ("fenced", ODD_DESC),
        ("plain", ""),
    ] {
        let mut body = upstream_body("https://upstream.invalid");
        body["description"] = desc.into();
        h.op_req(Method::PUT, &format!("/tools/{name}"))
            .json(&body)
            .await
            .assert_status_ok();
    }
    h.put_model("mpol", upstream_body("https://upstream.invalid"))
        .await
        .assert_status_ok();
    h.grant(&["checks-acme", "fenced", "plain", "mpol"]).await;
    for (path, policy) in [
        ("/tools/checks-acme", checks_policy()),
        ("/tools/fenced", fence_policy()),
        ("/models/mpol", checks_policy()),
    ] {
        h.op_req(Method::PUT, &format!("{path}/request-policy"))
            .json(&policy)
            .await
            .assert_status_ok();
    }
}

async fn listing(h: &H, path: &str) -> Vec<Value> {
    let r = h
        .agent
        .get(path)
        .add_header("authorization", &h.agent_bearer)
        .await;
    r.assert_status_ok();
    let v: Value = r.json();
    v.as_array()
        .or_else(|| v.get("tools").and_then(Value::as_array))
        .or_else(|| v.get("models").and_then(Value::as_array))
        .unwrap_or_else(|| panic!("{path} is not a listing: {v}"))
        .clone()
}

fn named<'a>(entries: &'a [Value], name: &str) -> &'a Value {
    entries
        .iter()
        .find(|e| e["name"] == name)
        .unwrap_or_else(|| panic!("{name} not listed: {entries:?}"))
}

#[tokio::test]
async fn tools_and_models_carry_the_exact_policy_and_only_where_set() {
    let h = setup().await;
    routes(&h).await;
    let tools = listing(&h, "/tools").await;
    let checks = named(&tools, "checks-acme");
    assert_eq!(checks["request_policy"], checks_policy());
    assert_eq!(checks["description"], CHECKS_DESC);
    assert_eq!(named(&tools, "fenced")["request_policy"], fence_policy());
    assert!(
        named(&tools, "plain").get("request_policy").is_none(),
        "a route without a policy has no request_policy key"
    );
    let models = listing(&h, "/models").await;
    assert_eq!(named(&models, "mpol")["request_policy"], checks_policy());
    // Clearing the policy removes the key on the next fetch.
    h.op_req(Method::DELETE, "/tools/fenced/request-policy")
        .await
        .assert_status_ok();
    let tools = listing(&h, "/tools").await;
    assert!(named(&tools, "fenced").get("request_policy").is_none());
}

#[tokio::test]
async fn personalized_skill_lists_each_rule_under_its_connection() {
    let h = setup().await;
    routes(&h).await;
    let r = h
        .agent
        .get("/skill")
        .add_header("authorization", &h.agent_bearer)
        .await;
    r.assert_status_ok();
    let skill = r.text();
    let personal = skill.split("## Personalized for").nth(1).unwrap();
    let table = personal.find("#### HTTP connections").unwrap();
    assert!(personal.contains(CHECKS_DESC));

    let checks = personal
        .find("#### Request policy for `checks-acme`")
        .expect("checks-acme section");
    assert!(table < checks);
    let section = &personal[checks..];
    let section = &section[..section[4..]
        .find("\n#### ")
        .map_or(section.len(), |i| i + 4)];
    assert!(section.contains(
        "Allowed requests:\n\n- `GET,HEAD /repos/acme/*/commits/*/check-runs`\n- `GET,HEAD /repos/acme/*/check-suites/*`\n"
    ));
    assert!(!section.contains("Refused requests"));
    assert!(section.contains("403 `request_not_allowed` before any upstream call"));

    assert!(personal.contains("#### Request policy for `fenced`"));
    assert!(personal.contains("Allowed requests:\n\n- `* /**`\n"));
    assert!(personal.contains("Refused requests:\n\n- `DELETE /**`\n- `* /repos/*/*/hooks/**`\n"));
    assert!(!personal.contains("Request policy for `plain`"));

    // The odd description renders as one escaped line, not table structure.
    assert!(!personal.contains("\n| injected | row |"));
    assert!(!personal.contains("`x`"));
    assert!(personal.contains("fenced &#124; route &#96;x&#96; &#124; injected &#124; row &#124;"));
}

#[tokio::test]
async fn unauthenticated_skill_names_no_route_or_rule() {
    let h = setup().await;
    routes(&h).await;
    let r = h.agent.get("/skill").await;
    r.assert_status_ok();
    let skill = r.text();
    for leak in [
        "checks-acme",
        "fenced",
        CHECKS_DESC,
        "/repos/acme/",
        "Request policy for",
        "hooks/**",
    ] {
        assert!(!skill.contains(leak), "unauthenticated /skill leaks {leak}");
    }
}
