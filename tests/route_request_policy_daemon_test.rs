//! AGENT-412 (F-006) — a route request policy on a running `locksmithd`:
//!
//! - a stored policy that no longer parses or validates fails closed (503
//!   `request_policy_invalid`, audit cause, Error operational-log line) and
//!   drops the route from `/tools` and the personalized `/skill`, while an
//!   unpolicied route for the same agent keeps working (spec Choice C10);
//! - a policy set through the CLI survives a SIGTERM restart on the same
//!   database;
//! - a policy write is seen by every request admitted after it commits, under
//!   concurrent request load, and a clear is seen by the next request.

#![allow(dead_code)]
#[path = "native_process/fixture.rs"]
mod fixture;
#[path = "native_process/observations.rs"]
mod observations;
#[path = "native_process/pki.rs"]
mod pki;
#[path = "explicit_binding_smoke/process.rs"]
mod process;

use fixture::Fixture;
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, ResponseTemplate};

const FENCED: &str = "fenced-route";
const OPEN: &str = "open-route";

async fn upstream() -> MockServer {
    let up = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&up)
        .await;
    up
}

/// A daemon with two None-auth tool routes on `up`, both granted and bound to
/// one agent. Returns the agent's bearer token.
async fn daemon(up: &MockServer) -> (Fixture, String) {
    let mut f = Fixture::new();
    f.start(process::DAEMON).await;
    for route in [FENCED, OPEN] {
        f.op(&[
            "tool",
            "put",
            route,
            "--upstream",
            &up.uri(),
            "--auth",
            "none",
            "--egress",
            "direct",
            "--description",
            &format!("{route} description"),
        ]);
    }
    let a = f.op(&[
        "agent",
        "register",
        "--name",
        "rp-daemon",
        "--allowlist",
        &format!("{FENCED},{OPEN}"),
    ]);
    let id = a["public_id"].as_str().unwrap();
    for route in [FENCED, OPEN] {
        f.op(&["agent", "set-credential", id, route, "--no-auth"]);
    }
    (f, a["token"].as_str().unwrap().to_owned())
}

fn set_policy(f: &Fixture, rule: &str) {
    f.op(&["tool", "request-policy", FENCED, "--allow", rule]);
}

/// GET `path` as the agent; returns status and the error code, if any.
async fn get(http: &reqwest::Client, url: String, token: &str) -> (u16, Option<String>) {
    let r = http.get(url).bearer_auth(token).send().await.unwrap();
    let status = r.status().as_u16();
    let body: Value = r.json().await.unwrap_or(Value::Null);
    (status, body["error"]["code"].as_str().map(str::to_owned))
}

async fn sent(up: &MockServer) -> usize {
    up.received_requests().await.unwrap().len()
}

async fn db(f: &Fixture, read_only: bool) -> sqlx::SqliteConnection {
    use sqlx::Connection;
    sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new()
            .filename(f.path().join("state.db"))
            .read_only(read_only)
            .busy_timeout(Duration::from_secs(10)),
    )
    .await
    .unwrap()
}

async fn scalar(f: &Fixture, sql: &str) -> i64 {
    use sqlx::Connection;
    let mut c = db(f, true).await;
    let n = sqlx::query_scalar(sql).fetch_one(&mut c).await.unwrap();
    c.close().await.unwrap();
    n
}

async fn invalid_audits(f: &Fixture) -> i64 {
    scalar(
        f,
        "SELECT COUNT(*) FROM audit WHERE tool = 'fenced-route' AND status = 503 \
         AND decision = 'denied' \
         AND json_extract(details, '$.cause') = 'request_policy_invalid'",
    )
    .await
}

async fn denied_audits(f: &Fixture) -> i64 {
    scalar(
        f,
        "SELECT COUNT(*) FROM audit WHERE tool = 'fenced-route' \
         AND event = 'request_policy_denied' AND status = 403",
    )
    .await
}

/// Error-level `request_policy_invalid` proxy log rows, once the async drain
/// has delivered at least `n`.
async fn invalid_logs(f: &Fixture, n: i64) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        use sqlx::Connection;
        let mut c = db(f, true).await;
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT COALESCE(fields, '') FROM operational_logs WHERE level = 'error' \
             AND component = 'proxy' AND event = 'request_policy_invalid' ORDER BY id",
        )
        .fetch_all(&mut c)
        .await
        .unwrap();
        c.close().await.unwrap();
        if rows.len() as i64 >= n {
            return rows;
        }
        assert!(
            Instant::now() < deadline,
            "fewer than {n} request_policy_invalid log rows: {rows:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Route names the agent sees in `/tools`, and the personalized `/skill`.
async fn discovery(f: &Fixture, token: &str) -> (Vec<String>, String) {
    let tools: Value = f
        .http
        .get(f.url("/tools"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let names = tools["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    let skill = f
        .http
        .get(f.url("/skill"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    (names, skill)
}

/// The personalized `/skill` lists `route` as an available connection (its
/// description and public path). The connection-policy section names every
/// allowlisted route whatever its state, so the bare name proves nothing.
fn listed(skill: &str, route: &str) -> bool {
    skill.contains(&format!("{route} description")) || skill.contains(&format!("/api/{route}`"))
}

#[tokio::test]
async fn an_invalid_stored_policy_fails_closed() {
    let up = upstream().await;
    let (f, token) = daemon(&up).await;
    set_policy(&f, "GET /items/*");
    let fenced = f.url(&format!("/api/{FENCED}/items/1"));
    let open = f.url(&format!("/api/{OPEN}/anything"));
    assert_eq!(get(&f.http, fenced.clone(), &token).await, (200, None));
    let (names, skill) = discovery(&f, &token).await;
    assert!(names.contains(&FENCED.to_owned()), "{names:?}");
    assert!(listed(&skill, FENCED), "valid policy route listed: {skill}");

    for (i, bad) in [r#"{"allow":[]}"#, "not json"].into_iter().enumerate() {
        {
            use sqlx::Connection;
            let mut c = db(&f, false).await;
            let n =
                sqlx::query("UPDATE route_request_policies SET policy = ? WHERE registration = ?")
                    .bind(bad)
                    .bind(FENCED)
                    .execute(&mut c)
                    .await
                    .unwrap()
                    .rows_affected();
            assert_eq!(n, 1);
            c.close().await.unwrap();
        }
        let before = sent(&up).await;
        let audits = invalid_audits(&f).await;
        let r = f
            .http
            .get(fenced.clone())
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 503, "{bad}");
        let body: Value = r.json().await.unwrap();
        assert_eq!(body["error"]["type"], "availability_error", "{body}");
        assert_eq!(body["error"]["code"], "request_policy_invalid", "{body}");
        assert_eq!(sent(&up).await, before, "{bad}: nothing sent upstream");
        assert_eq!(invalid_audits(&f).await, audits + 1, "{bad}: one audit row");
        let logs = invalid_logs(&f, i as i64 + 1).await;
        assert_eq!(logs.len(), i + 1, "{bad}: one error log row each: {logs:?}");
        assert!(logs.iter().all(|l| l.contains(FENCED)), "{logs:?}");
        assert!(!logs.iter().any(|l| l.contains(&token)), "no token logged");

        let (names, skill) = discovery(&f, &token).await;
        assert!(!names.contains(&FENCED.to_owned()), "{bad}: {names:?}");
        assert!(names.contains(&OPEN.to_owned()), "{bad}: {names:?}");
        assert!(
            !listed(&skill, FENCED),
            "{bad}: hidden from /skill: {skill}"
        );
        assert!(listed(&skill, OPEN), "{bad}: open route in /skill: {skill}");
        let before = sent(&up).await;
        assert_eq!(get(&f.http, open.clone(), &token).await, (200, None));
        assert_eq!(sent(&up).await, before + 1, "the open route still forwards");
    }

    // The operator can recover by clearing it.
    f.op(&["tool", "request-policy", FENCED, "--clear"]);
    assert_eq!(get(&f.http, fenced, &token).await, (200, None));
    let (names, _) = discovery(&f, &token).await;
    assert!(names.contains(&FENCED.to_owned()), "{names:?}");
}

#[tokio::test]
async fn a_policy_survives_a_restart() {
    let up = upstream().await;
    let (mut f, token) = daemon(&up).await;
    set_policy(&f, "GET /items/*");
    f.stop();
    f.start(process::DAEMON).await;
    let refused = get(&f.http, f.url(&format!("/api/{FENCED}/other/1")), &token).await;
    assert_eq!(refused, (403, Some("request_not_allowed".into())));
    assert_eq!(sent(&up).await, 0, "a refused request sends nothing");
    let allowed = get(&f.http, f.url(&format!("/api/{FENCED}/items/1")), &token).await;
    assert_eq!(allowed, (200, None));
    assert_eq!(sent(&up).await, 1);
    f.stop();
}

/// One response from a request loop: when the request was started and when
/// its response arrived, and what came back.
struct Seen {
    started: Instant,
    finished: Instant,
    status: u16,
    code: Option<String>,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_policy_write_is_seen_by_requests_after_it_commits() {
    let up = upstream().await;
    let (f, token) = daemon(&up).await;
    let a = "GET /items/*";
    let b = "GET /other/*";
    set_policy(&f, a);
    let url = f.url(&format!("/api/{FENCED}/items/1"));
    let seen = Arc::new(Mutex::new(Vec::<Seen>::new()));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let loops: Vec<_> = (0..4)
        .map(|_| {
            let (http, url, token) = (f.http.clone(), url.clone(), token.clone());
            let (seen, stop) = (seen.clone(), stop.clone());
            tokio::spawn(async move {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let started = Instant::now();
                    let (status, code) = get(&http, url.clone(), &token).await;
                    seen.lock().unwrap().push(Seen {
                        started,
                        finished: Instant::now(),
                        status,
                        code,
                    });
                }
            })
        })
        .collect();

    // Each window: (policy A?, when its PUT returned, when the next PUT was
    // sent). A request that started after a PUT returned and finished before
    // the next one was sent was admitted inside the window, so that policy
    // judged it; one that overlaps the next PUT may see either.
    let mut windows: Vec<(bool, Instant, Instant)> = Vec::new();
    for (i, policy) in [a, b, a, b, a, b].into_iter().enumerate() {
        let sending = Instant::now();
        if let Some(last) = windows.last_mut() {
            last.2 = sending;
        }
        tokio::task::block_in_place(|| set_policy(&f, policy));
        let committed = Instant::now();
        let allows = policy == a;
        windows.push((allows, committed, committed + Duration::from_secs(3600)));
        let want = if allows { 200 } else { 403 };
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if seen
                .lock()
                .unwrap()
                .iter()
                .any(|s| s.started > committed && s.status == want)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "switch {i}: no {want} within 10 s"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for l in loops {
        l.await.unwrap();
    }

    let seen = std::mem::take(&mut *seen.lock().unwrap());
    let mut judged = 0;
    let ok = seen.iter().filter(|s| s.status == 200).count();
    let refused = seen.iter().filter(|s| s.status == 403).count();
    assert!(ok >= 1 && refused >= 1, "{ok} allowed, {refused} refused");
    for s in seen.iter() {
        assert!(
            (s.status == 200 && s.code.is_none())
                || (s.status == 403 && s.code.as_deref() == Some("request_not_allowed")),
            "unexpected response {} {:?}",
            s.status,
            s.code
        );
        // Seen after commit: inside a window, the window's policy decides.
        if let Some((w, (allows, from, _))) = windows
            .iter()
            .enumerate()
            .find(|(_, (_, from, to))| s.started > *from && s.finished < *to)
        {
            judged += 1;
            assert_eq!(
                s.status == 200,
                *allows,
                "a request judged by a stale policy: window {w}, started {:?} after the PUT returned",
                s.started - *from
            );
        }
    }
    assert!(judged > 0, "no request fell wholly inside a window");
    assert_eq!(
        sent(&up).await,
        ok,
        "upstream got exactly the allowed requests"
    );
    assert_eq!(
        denied_audits(&f).await,
        refused as i64,
        "one audit row per 403"
    );

    // Immediately after the PUT or DELETE returns, the next request sees it.
    let other = f.url(&format!("/api/{FENCED}/other/1"));
    tokio::task::block_in_place(|| set_policy(&f, a));
    assert_eq!(
        get(&f.http, other.clone(), &token).await,
        (403, Some("request_not_allowed".into()))
    );
    tokio::task::block_in_place(|| set_policy(&f, b));
    assert_eq!(get(&f.http, other.clone(), &token).await, (200, None));
    assert_eq!(
        get(&f.http, url.clone(), &token).await,
        (403, Some("request_not_allowed".into()))
    );
    tokio::task::block_in_place(|| f.op(&["tool", "request-policy", FENCED, "--clear"]));
    assert_eq!(get(&f.http, url, &token).await, (200, None));
}
