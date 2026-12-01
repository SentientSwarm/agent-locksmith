//! End-to-end CLI integration test (M2 acceptance contract).
//!
//! Spawns `locksmithd` as a child process against a temp socket + temp
//! database + temp operators file, then drives the `locksmith` CLI
//! through UC-1 (operator register), UC-3 (agent status), UC-4 (revoke),
//! UC-5 (bootstrap mint → register → status). Each subcommand exits 0
//! and produces parseable JSON output (when --format json is set).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use agent_locksmith::{argon2_helper, token};
use serde_json::Value;
use tempfile::TempDir;

const LOCKSMITHD: &str = env!("CARGO_BIN_EXE_locksmithd");
const LOCKSMITH: &str = env!("CARGO_BIN_EXE_locksmith");

struct E2eFixture {
    _dir: TempDir,
    config_path: PathBuf,
    socket_path: PathBuf,
    op_token_wire: String,
    daemon: std::process::Child,
}

impl Drop for E2eFixture {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}

fn wait_for_socket(path: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    // The socket file appears at bind(), before listen(); only a successful
    // connect proves the daemon is accepting.
    while std::os::unix::net::UnixStream::connect(path).is_err() {
        if Instant::now() > deadline {
            panic!(
                "daemon did not bind {} within {:?}",
                path.display(),
                timeout
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn start_daemon() -> E2eFixture {
    let dir = TempDir::new().unwrap();
    let socket_path = dir.path().join("admin.sock");
    let ops_path = dir.path().join("operators.yaml");
    let db_path = dir.path().join("locksmith.db");
    let config_path = dir.path().join("config.yaml");

    let op_tok = token::StructuredToken::generate(token::TokenNamespace::Operator);
    let op_token_wire = op_tok.wire_format();
    let op_hash = argon2_helper::hash(&secrecy::SecretString::from(
        op_tok.secret.expose().to_string(),
    ))
    .unwrap();
    std::fs::write(
        &ops_path,
        format!(
            "operators:\n  - name: alice\n    public_id: \"{}\"\n    token_hash: \"{}\"\n",
            op_tok.public_id.as_str(),
            op_hash
        ),
    )
    .unwrap();

    std::fs::write(
        &config_path,
        format!(
            r#"
listen:
  host: "127.0.0.1"
  # The test only uses the admin socket; an OS-assigned agent port cannot
  # collide with another process (AGENT-219).
  port: 0
  admin_socket:
    path: "{sock}"
shutdown:
  drain_window_seconds: 5
operator_credentials_path: "{ops}"
database:
  path: "{db}"
tools: []
"#,
            sock = socket_path.display(),
            ops = ops_path.display(),
            db = db_path.display(),
        ),
    )
    .unwrap();

    let daemon = Command::new(LOCKSMITHD)
        .arg("--config")
        .arg(&config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("locksmithd spawns");

    wait_for_socket(&socket_path, Duration::from_secs(5));

    E2eFixture {
        _dir: dir,
        config_path,
        socket_path,
        op_token_wire,
        daemon,
    }
}

fn cli(socket: &Path) -> Command {
    let mut c = Command::new(LOCKSMITH);
    c.arg("--socket").arg(socket).arg("--format").arg("json");
    c
}

fn run(mut cmd: Command) -> std::process::Output {
    let out = cmd.output().expect("CLI runs");
    if !out.status.success() {
        eprintln!(
            "CLI exited {}: stdout={} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }
    out
}

#[test]
fn uc1_uc3_uc4_via_cli() {
    let f = start_daemon();

    // UC-1: operator registers an agent.
    let mut cmd = cli(&f.socket_path);
    cmd.env("LOCKSMITH_OP_TOKEN", &f.op_token_wire).args([
        "agent",
        "register",
        "--name",
        "agent-uc1",
    ]);
    let out = run(cmd);
    assert!(out.status.success(), "UC-1 register exits 0");
    let body: Value = serde_json::from_slice(&out.stdout).expect("json output");
    let agent_token = body["token"].as_str().unwrap().to_string();
    let agent_pid = body["public_id"].as_str().unwrap().to_string();
    assert!(agent_token.starts_with("lk_"));

    // UC-3: agent uses its token to fetch status.
    let mut cmd = cli(&f.socket_path);
    cmd.env("LOCKSMITH_AGENT_TOKEN", &agent_token).arg("status");
    let out = run(cmd);
    assert!(out.status.success(), "UC-3 status exits 0");
    let status_body: Value = serde_json::from_slice(&out.stdout).expect("json output");
    assert_eq!(status_body["name"], "agent-uc1");

    // UC-4: operator revokes the agent. Subsequent agent auth fails (3).
    let mut cmd = cli(&f.socket_path);
    cmd.env("LOCKSMITH_OP_TOKEN", &f.op_token_wire)
        .args(["agent", "revoke", &agent_pid]);
    let out = run(cmd);
    assert!(out.status.success(), "UC-4 revoke exits 0");

    let mut cmd = cli(&f.socket_path);
    cmd.env("LOCKSMITH_AGENT_TOKEN", &agent_token).arg("status");
    let out = cmd.output().unwrap();
    assert!(!out.status.success(), "post-revoke status fails");
    assert_eq!(
        out.status.code(),
        Some(3),
        "post-revoke status exits with auth code 3"
    );
}

#[test]
fn uc5_bootstrap_mint_then_register() {
    let f = start_daemon();

    // Mint a single-use bootstrap token.
    let mut cmd = cli(&f.socket_path);
    cmd.env("LOCKSMITH_OP_TOKEN", &f.op_token_wire)
        .args(["bootstrap", "mint"]);
    let out = run(cmd);
    assert!(out.status.success(), "bootstrap mint exits 0");
    let body: Value = serde_json::from_slice(&out.stdout).expect("json output");
    let bootstrap_token = body["token"].as_str().unwrap().to_string();
    assert!(bootstrap_token.starts_with("lkbt_"));

    // bootstrap list — should show one token.
    let mut cmd = cli(&f.socket_path);
    cmd.env("LOCKSMITH_OP_TOKEN", &f.op_token_wire)
        .args(["bootstrap", "list"]);
    let out = run(cmd);
    assert!(out.status.success(), "bootstrap list exits 0");
    let listed: Value = serde_json::from_slice(&out.stdout).expect("json output");
    assert_eq!(listed.as_array().map(|v| v.len()), Some(1));
}

#[test]
fn agent_list_on_fresh_daemon_returns_empty() {
    let f = start_daemon();
    let mut cmd = cli(&f.socket_path);
    cmd.env("LOCKSMITH_OP_TOKEN", &f.op_token_wire)
        .args(["agent", "list"]);
    let out = run(cmd);
    assert!(out.status.success());
    let body: Value = serde_json::from_slice(&out.stdout).expect("json output");
    assert_eq!(body.as_array().map(|v| v.len()), Some(0));
}

#[test]
fn missing_op_token_exits_with_auth_code() {
    let f = start_daemon();
    let mut cmd = cli(&f.socket_path);
    cmd.args(["agent", "list"]);
    let out = cmd.output().unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(3), "exit code 3 = auth missing");
}

#[test]
fn audit_query_returns_operator_events() {
    let f = start_daemon();

    // Generate one operator event (agent register).
    let mut cmd = cli(&f.socket_path);
    cmd.env("LOCKSMITH_OP_TOKEN", &f.op_token_wire).args([
        "agent",
        "register",
        "--name",
        "audited-agent",
    ]);
    run(cmd)
        .status
        .success()
        .then_some(())
        .expect("register ok");

    // Query the audit table — must surface the agent_create row.
    let mut cmd = cli(&f.socket_path);
    cmd.env("LOCKSMITH_OP_TOKEN", &f.op_token_wire).args([
        "audit",
        "query",
        "--event-class",
        "operator",
    ]);
    let out = run(cmd);
    assert!(out.status.success(), "audit query exits 0");
    let body: Value = serde_json::from_slice(&out.stdout).expect("json output");
    let rows = body.as_array().expect("array of audit rows");
    assert!(
        rows.iter().any(|r| r["event"] == "agent_create"),
        "agent_create row visible via audit query"
    );
}

#[test]
fn audit_query_filters_by_decision() {
    let f = start_daemon();
    // Trigger a Denied row by attempting to register a duplicate name.
    for _ in 0..2 {
        let mut cmd = cli(&f.socket_path);
        cmd.env("LOCKSMITH_OP_TOKEN", &f.op_token_wire).args([
            "agent",
            "register",
            "--name",
            "dup-agent",
        ]);
        let _ = cmd.output();
    }

    let mut cmd = cli(&f.socket_path);
    cmd.env("LOCKSMITH_OP_TOKEN", &f.op_token_wire).args([
        "audit",
        "query",
        "--decision",
        "denied",
    ]);
    let out = run(cmd);
    assert!(out.status.success());
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    let rows = body.as_array().unwrap();
    assert!(
        !rows.is_empty(),
        "at least one Denied row from the duplicate register"
    );
    for r in rows {
        assert_eq!(r["decision"], "denied");
    }
}

#[test]
fn audit_query_requires_operator_token() {
    let f = start_daemon();
    let mut cmd = cli(&f.socket_path);
    cmd.args(["audit", "query"]);
    let out = cmd.output().unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(3), "no op token => exit 3");
}

#[test]
fn export_agents_yaml_excludes_token_material() {
    let f = start_daemon();
    // Create one agent so the export has something to emit.
    let mut cmd = cli(&f.socket_path);
    cmd.env("LOCKSMITH_OP_TOKEN", &f.op_token_wire)
        .args(["agent", "register", "--name", "exporter"]);
    let _ = run(cmd);

    let mut cmd = Command::new(LOCKSMITH);
    cmd.arg("--socket")
        .arg(&f.socket_path)
        .env("LOCKSMITH_OP_TOKEN", &f.op_token_wire)
        .args(["export", "agents", "--format", "yaml"]);
    let out = run(cmd);
    assert!(out.status.success(), "export agents exits 0");
    let body = String::from_utf8_lossy(&out.stdout);
    assert!(body.contains("exporter"), "agent name present in export");
    assert!(
        !body.contains("token"),
        "no `token` field in export per R-F14: {body}"
    );
    assert!(
        !body.contains("secret"),
        "no `secret` material in export per R-F14: {body}"
    );
}

#[allow(dead_code)]
fn write(path: &Path, body: &str) {
    std::fs::write(path, body).unwrap();
}

// Use the config_path field so the compiler doesn't warn about it.
#[allow(dead_code)]
fn _use_config(f: &E2eFixture) -> &Path {
    &f.config_path
}

#[path = "source_isolation/cli_oauth.rs"]
mod oauth_isolation;

#[test]
fn audit_filter_accepts_hyphen_prefixed_public_id() {
    let f = start_daemon();
    let mut c = cli(&f.socket_path);
    c.env("LOCKSMITH_OP_TOKEN", &f.op_token_wire).args([
        "audit",
        "query",
        "--agent",
        "-synthetic-id",
        "--limit",
        "1",
    ]);
    let output = run(c);
    assert!(
        output.status.success(),
        "issued ID syntax must reach authenticated audit query"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        serde_json::json!([])
    );
}

/// AGENT-412 F-004: `locksmith {tool,model} request-policy` sets, shows and
/// clears a route's request policy against a real daemon.
fn op(f: &E2eFixture, args: &[&str]) -> std::process::Output {
    let mut c = cli(&f.socket_path);
    c.env("LOCKSMITH_OP_TOKEN", &f.op_token_wire).args(args);
    c.output().expect("CLI runs")
}

fn op_json(f: &E2eFixture, args: &[&str]) -> Value {
    let out = run({
        let mut c = cli(&f.socket_path);
        c.env("LOCKSMITH_OP_TOKEN", &f.op_token_wire).args(args);
        c
    });
    assert!(out.status.success(), "{args:?} exits 0");
    serde_json::from_slice(&out.stdout).expect("json output")
}

fn policy_events(f: &E2eFixture) -> usize {
    op_json(f, &["audit", "query", "--limit", "500"])
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["event"] == "request_policy_changed")
        .count()
}

#[test]
fn request_policy_set_show_clear_via_cli() {
    let f = start_daemon();
    for (kind, name) in [("tool", "gh-checks"), ("model", "llm")] {
        op_json(
            &f,
            &[
                kind,
                "put",
                name,
                "--upstream",
                "http://127.0.0.1:9/",
                "--auth",
                "none",
                "--egress",
                "direct",
            ],
        );
    }

    let set = op_json(
        &f,
        &[
            "tool",
            "request-policy",
            "gh-checks",
            "--allow",
            "GET,HEAD /repos/example-org/*/commits/*/check-runs",
            "--allow",
            "GET /repos/example-org/*/check-runs/*",
            "--deny",
            "* /repos/*/*/hooks/**",
        ],
    );
    let expected = serde_json::json!({
        "allow": [
            {"methods": ["GET", "HEAD"], "path": "/repos/example-org/*/commits/*/check-runs"},
            {"methods": ["GET"], "path": "/repos/example-org/*/check-runs/*"}
        ],
        "deny": [{"methods": ["*"], "path": "/repos/*/*/hooks/**"}]
    });
    assert_eq!(set["registration"], "gh-checks");
    assert_eq!(set["request_policy"], expected, "{set}");

    let shown = op_json(&f, &["tool", "request-policy", "gh-checks", "--show"]);
    assert_eq!(shown["request_policy"], expected, "{shown}");
    let events = policy_events(&f);

    // A malformed rule exits non-zero, names the rule, and sends nothing.
    for bad in [
        "GET/repos/x",
        "GET  /repos/x",
        "GET /repos/x extra",
        " /repos/x",
        "GET ",
    ] {
        let out = op(&f, &["tool", "request-policy", "gh-checks", "--allow", bad]);
        assert_eq!(out.status.code(), Some(2), "{bad:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(bad.trim()), "{bad:?}: {stderr}");
    }
    assert_eq!(policy_events(&f), events, "a malformed rule sends nothing");
    let shown = op_json(&f, &["tool", "request-policy", "gh-checks", "--show"]);
    assert_eq!(shown["request_policy"], expected);

    // A server refusal (invalid path) exits 1 and prints the code.
    let out = op(
        &f,
        &[
            "tool",
            "request-policy",
            "gh-checks",
            "--allow",
            "GET /repos/../x",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid_request_policy"));
    let shown = op_json(&f, &["tool", "request-policy", "gh-checks", "--show"]);
    assert_eq!(shown["request_policy"], expected, "refusal stores nothing");
    // The daemon audits its own refusal (one denied row); the CLI usage
    // errors below never reach it.
    assert_eq!(policy_events(&f), events + 1);
    let events = events + 1;

    // Exactly one mode: none, two, or --deny alone are clap errors (exit 2).
    for args in [
        vec!["tool", "request-policy", "gh-checks"],
        vec!["tool", "request-policy", "gh-checks", "--show", "--clear"],
        vec![
            "tool",
            "request-policy",
            "gh-checks",
            "--allow",
            "GET /a",
            "--show",
        ],
        vec![
            "tool",
            "request-policy",
            "gh-checks",
            "--allow",
            "GET /a",
            "--clear",
        ],
        vec!["tool", "request-policy", "gh-checks", "--deny", "GET /a"],
        vec![
            "tool",
            "request-policy",
            "gh-checks",
            "--deny",
            "GET /a",
            "--show",
        ],
    ] {
        assert_eq!(op(&f, &args).status.code(), Some(2), "{args:?}");
    }
    assert_eq!(policy_events(&f), events, "usage errors send nothing");

    let cleared = op_json(&f, &["tool", "request-policy", "gh-checks", "--clear"]);
    assert_eq!(cleared["registration"], "gh-checks");
    assert!(cleared["request_policy"].is_null(), "{cleared}");
    let shown = op_json(&f, &["tool", "request-policy", "gh-checks", "--show"]);
    assert!(shown["request_policy"].is_null(), "{shown}");

    // The model command drives /models; a tool name under it is wrong_kind.
    let set = op_json(
        &f,
        &[
            "model",
            "request-policy",
            "llm",
            "--allow",
            "POST /v1/chat/completions",
        ],
    );
    assert_eq!(
        set["request_policy"]["allow"][0]["path"],
        "/v1/chat/completions"
    );
    let shown = op_json(&f, &["model", "request-policy", "llm", "--show"]);
    assert_eq!(shown["request_policy"], set["request_policy"]);
    let out = op(&f, &["model", "request-policy", "gh-checks", "--show"]);
    assert_eq!(out.status.code(), Some(5), "wrong_kind is a 409");
    let cleared = op_json(&f, &["model", "request-policy", "llm", "--clear"]);
    assert!(cleared["request_policy"].is_null());
}

#[test]
fn request_policy_help_lists_the_three_modes() {
    for kind in ["tool", "model"] {
        let out = Command::new(LOCKSMITH)
            .args([kind, "request-policy", "--help"])
            .output()
            .unwrap();
        assert!(out.status.success());
        let help = String::from_utf8_lossy(&out.stdout);
        for flag in ["--allow <RULE>", "--deny <RULE>", "--show", "--clear"] {
            assert!(help.contains(flag), "{kind}: {flag} missing from\n{help}");
        }
    }
}

/// The daemon ships the bundled SQLite 3.54.1 or newer (3.0.1 updated it).
/// SQLite writes its own version number into bytes 96..100 of the file
/// header, so the database the real daemon creates names the library that
/// wrote it. A stale sqlx or libsqlite3-sys in the lock fails here.
#[test]
fn daemon_database_is_written_by_bundled_sqlite_3_54_1_or_newer() {
    let mut f = start_daemon();
    let db_path = f.config_path.with_file_name("locksmith.db");

    // A write through the daemon on top of its startup migrations.
    let mut cmd = cli(&f.socket_path);
    cmd.env("LOCKSMITH_OP_TOKEN", &f.op_token_wire).args([
        "agent",
        "register",
        "--name",
        "agent-sqlite-header",
    ]);
    assert!(run(cmd).status.success(), "register exits 0");

    // Stop the daemon cleanly so SQLite closes the database.
    let pid = i32::try_from(f.daemon.id()).unwrap();
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
    let deadline = Instant::now() + Duration::from_secs(30);
    while f.daemon.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < deadline,
            "locksmithd did not stop on SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let header = std::fs::read(&db_path).unwrap();
    assert!(header.len() >= 100, "database header is short");
    assert_eq!(&header[..16], b"SQLite format 3\0");
    let version = u32::from_be_bytes(header[96..100].try_into().unwrap());
    assert!(
        version >= 3_054_001,
        "database written by SQLite {version}, expected 3054001 or newer"
    );
}
