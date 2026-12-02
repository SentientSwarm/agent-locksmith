#[path = "assigned_port.rs"]
mod assigned_port;
#[path = "../support/fixed_port.rs"]
mod fixed_port;
use super::{pki::Pki, process};
pub use fixed_port::fixed_port;
use serde_json::{Value, json};
use std::{
    path::Path,
    process::Stdio,
    time::{Duration, Instant},
};

pub struct Fixture {
    pub dir: tempfile::TempDir,
    pub pki: Pki,
    pub port: u16,
    /// The port in config.yaml: 0 unless `use_stable_port` was called.
    configured_port: u16,
    pub operator: String,
    pub daemon: Option<process::Guard>,
    pub http: reqwest::Client,
    /// Extra environment for the daemon (e.g. a PATH holding a fake `op`).
    pub daemon_env: Vec<(String, std::ffi::OsString)>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        drop(self.daemon.take());
    }
}
impl Fixture {
    pub fn new() -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        let pki = Pki::write(dir.path());
        let operator = operator(dir.path());
        // Port 0 in config; each start reads the OS-assigned port from the
        // daemon log, so no probed port can be taken first (AGENT-219).
        let port = 0;
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .add_root_certificate(reqwest::Certificate::from_pem(pki.ca.as_bytes()).unwrap())
            .build()
            .unwrap();
        let f = Self {
            dir,
            pki,
            port,
            configured_port: port,
            operator,
            daemon: None,
            http,
            daemon_env: Vec::new(),
        };
        f.config();
        f
    }
    pub fn path(&self) -> &Path {
        self.dir.path()
    }
    pub fn url(&self, path: &str) -> String {
        format!("https://127.0.0.1:{}{path}", self.port)
    }
    fn config(&self) {
        let p = |name| self.path().join(name);
        let value = json!({"listen":{"host":"127.0.0.1","port":self.port,"auth_mode":"both",
            "admin_socket":{"path":p("admin.sock")},"mtls":{"ca_bundle_path":p("ca.pem"),
            "server_cert_path":p("server.pem"),"server_key_path":p("server.key")}},
            "database":{"path":p("state.db")},"operator_credentials_path":p("operators.yaml"),
            "tools":[],"shutdown":{"drain_window_seconds":2}});
        std::fs::write(p("config.yaml"), value.to_string()).unwrap();
        std::fs::write(
            p("mcp.json"),
            json!({"protocol_version":"2025-11-25","allow_private_destination":true}).to_string(),
        )
        .unwrap();
    }
    pub async fn start(&mut self, binary: &str) {
        self.start_with_key(binary, None).await;
    }
    pub async fn start_with_key(&mut self, binary: &str, key: Option<&str>) {
        self.start_with_keys(binary, key, None).await;
    }
    pub async fn start_with_keys(&mut self, binary: &str, key: Option<&str>, oauth: Option<&str>) {
        assert!(self.daemon.is_none());
        let _ = std::fs::remove_file(self.path().join("admin.sock"));
        let log = std::fs::File::create(self.path().join("daemon.log")).unwrap();
        // With port 0 each start binds a fresh OS-assigned port, which
        // `ready` reads from the log.
        self.port = self.configured_port;
        let mut c = process::command(binary);
        c.args(["--config"]).arg(self.path().join("config.yaml"));
        if let Some(key) = key {
            c.env("LOCKSMITH_CREDENTIAL_SEALING_KEY", key);
        }
        if let Some(key) = oauth {
            c.env("LOCKSMITH_OAUTH_SEALING_KEY", key);
        }
        for (k, v) in &self.daemon_env {
            c.env(k, v);
        }
        c.env(
            "RUST_LOG",
            "locksmithd=info,agent_locksmith=info,rmcp=trace",
        );
        c.stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log));
        self.daemon = Some(process::Guard(c.spawn().unwrap()));
        self.ready().await;
    }
    async fn ready(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            self.assert_running();
            self.adopt_assigned_port();
            if self.path().join("admin.sock").exists()
                && self
                    .http
                    .get(self.url("/livez"))
                    .send()
                    .await
                    .is_ok_and(|r| r.status() == 200)
            {
                break;
            }
            assert!(Instant::now() < deadline, "TLS daemon readiness deadline");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    /// Configure a fixed port instead of port 0. Only for prior binaries,
    /// which log the configured rather than the bound address (AGENT-219).
    /// It comes from below the ephemeral range, where nothing else in this
    /// test binary is handed it before the daemon binds it (AGENT-295).
    pub fn use_stable_port(&mut self) {
        let port = fixed_port();
        let path = self.path().join("config.yaml");
        let mut config: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        config["listen"]["port"] = port.into();
        std::fs::write(path, config.to_string()).unwrap();
        self.configured_port = port;
        self.port = port;
    }
    /// Forget an adopted port before a daemon start that bypasses `start`,
    /// so the readiness loop reads that start's bound port.
    pub fn reset_assigned_port(&mut self) {
        self.port = self.configured_port;
    }
    /// Adopt the agent port the daemon reported binding, once it has.
    pub fn adopt_assigned_port(&mut self) {
        if self.port == 0
            && let Some(port) = assigned_port::read(self.path())
        {
            self.port = port;
        }
    }
    /// The admin HTTPS port the daemon reported binding, if enabled.
    pub fn admin_https_port(&self) -> Option<u16> {
        assigned_port::admin_https(self.path())
    }
    /// The admin HTTPS port once the daemon has logged it. That listener
    /// starts on its own task, so readiness can come before the log line.
    pub async fn wait_admin_https_port(&self) -> u16 {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            if let Some(port) = self.admin_https_port() {
                return port;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "admin HTTPS never bound"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
    fn assert_running(&mut self) {
        let status = self.daemon.as_mut().unwrap().0.try_wait().unwrap();
        if let Some(status) = status {
            // The log lives in the fixture's temp dir, gone after the panic;
            // its tail is the only record of why the daemon stopped.
            let log = std::fs::read_to_string(self.path().join("daemon.log")).unwrap_or_default();
            let tail: Vec<&str> = log.lines().rev().take(40).collect();
            let tail: Vec<&str> = tail.into_iter().rev().collect();
            panic!(
                "daemon exited during setup ({status}); log tail:\n{}",
                tail.join("\n")
            );
        }
    }
    pub fn stop(&mut self) {
        let mut child = self.daemon.take().unwrap();
        let mut signal = process::command("kill");
        signal.args(["-TERM", &child.0.id().to_string()]);
        assert!(process::run(signal).status.success());
        assert!(
            process::wait(&mut child.0).success(),
            "graceful native daemon stop"
        );
        super::observations::joined(self.path());
    }
    pub fn command(&self, args: &[&str]) -> std::process::Command {
        let mut c = process::command(process::CLI);
        c.arg("--socket")
            .arg(self.path().join("admin.sock"))
            .args(["--format", "json"])
            .args(args);
        c.env("LOCKSMITH_OP_TOKEN", &self.operator);
        c
    }
    pub fn op(&self, args: &[&str]) -> Value {
        let r = process::run(self.command(args));
        assert!(
            r.status.success(),
            "operator command failed (output withheld)"
        );
        if r.stdout.is_empty() {
            Value::Null
        } else {
            process::json(r)
        }
    }
    pub fn enroll(&self, name: &str, endpoint: &str) -> Value {
        self.op(&[
            "tool",
            "put",
            "native",
            "--upstream",
            endpoint,
            "--auth",
            "none",
            "--egress",
            "direct",
            "--protocol",
            "mcp_streamable_http",
            "--mcp-config-file",
            self.path().join("mcp.json").to_str().unwrap(),
        ]);
        let a = self.op(&["agent", "register", "--name", name, "--allowlist", "native"]);
        self.op(&[
            "agent",
            "set-credential",
            a["public_id"].as_str().unwrap(),
            "native",
            "--no-auth",
        ]);
        a
    }
}
fn operator(path: &Path) -> String {
    let mut c = process::command(process::CLI);
    c.args(["bootstrap-operator", "--name", "fixture"]);
    let out = process::run(c);
    assert!(out.status.success());
    std::fs::write(path.join("operators.yaml"), out.stdout).unwrap();
    String::from_utf8(out.stderr)
        .unwrap()
        .lines()
        .map(str::trim)
        .find(|s| s.starts_with("lkop_"))
        .unwrap()
        .to_owned()
}
