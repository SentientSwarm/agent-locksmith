//! T6.3/T6.4 — the running daemon enforces mTLS revocation.
//!
//! `listen.mtls.blocklist_path` and `listen.mtls.crl_url` must reach the
//! agent listener's validator: a client cert whose serial is in the local
//! emergency blocklist (including one added by `locksmith mtls revoke`
//! while the daemon runs) or in the configured CRL is refused, as
//! `docs/operator/runbooks/mtls-revocation.md` promises.
//!
//! `listen.admin_https.mtls.blocklist_path` and `listen.admin_https.mtls.crl_url`
//! do the same for operator certificates on admin HTTPS under `auth_mode:
//! mtls` and `both`, with the CRL trusted against the operator CA bundle and
//! its last good copy kept in `admin-mtls-crl-cache.pem`.

use agent_locksmith::config::parse_config_str;
use agent_locksmith::repo::AgentRepository;
use agent_locksmith::{argon2_helper, daemon, migrations, token};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CrlDistributionPoint,
    CrlIssuingDistributionPoint, DistinguishedName, DnType, IsCa, KeyIdMethod, KeyPair,
    KeyUsagePurpose, RevocationReason, RevokedCertParams, SerialNumber,
};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use time::macros::datetime;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const AGENT_SERIAL: u64 = 0x7a11;
const AGENT_SERIAL_HEX: &str = "7a11";
/// Operator certificates for admin HTTPS: alice and bob, same CA.
const ALICE_SERIAL: u64 = 0x0a11ce;
const ALICE_SERIAL_HEX: &str = "0a11ce";
const BOB_SERIAL: u64 = 0x0b0b;
const BOB_SERIAL_HEX: &str = "0b0b";

struct Pki {
    ca_pem: String,
    crl_pem: String,
    /// Signed by the same CA, revoking nothing.
    empty_crl_pem: String,
    /// Signed by the same CA, revoking alice's operator certificate.
    operator_crl_pem: String,
    server_cert_pem: String,
    server_key_pem: String,
    agent_identity_pem: String,
    alice_identity_pem: String,
    bob_identity_pem: String,
}

fn client_identity(cn: &str, serial: u64, ca: &rcgen::Certificate, ca_key: &KeyPair) -> String {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    params.distinguished_name = dn;
    params.serial_number = Some(SerialNumber::from(serial));
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, ca, ca_key).unwrap();
    format!("{}{}", cert.pem(), key.serialize_pem())
}

fn mint_pki() -> Pki {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "revocation-test-ca");
    ca_params.distinguished_name = dn;
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();

    let mut server_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    server_params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap()));
    let server_key = KeyPair::generate().unwrap();
    let server = server_params.signed_by(&server_key, &ca, &ca_key).unwrap();

    let mut agent_params = CertificateParams::new(vec!["agent-r.local".to_string()]).unwrap();
    let mut agent_dn = DistinguishedName::new();
    agent_dn.push(DnType::CommonName, "agent-r");
    agent_params.distinguished_name = agent_dn;
    agent_params.serial_number = Some(SerialNumber::from(AGENT_SERIAL));
    let agent_key = KeyPair::generate().unwrap();
    let agent = agent_params.signed_by(&agent_key, &ca, &ca_key).unwrap();

    let crl = CertificateRevocationListParams {
        this_update: datetime!(2026-01-01 0:00 UTC),
        next_update: datetime!(2036-01-01 0:00 UTC),
        crl_number: SerialNumber::from(1u64),
        // Shaped like step-ca's: an IDP naming only a distribution point
        // with no port, which is not the URL locksmith fetches from.
        issuing_distribution_point: Some(CrlIssuingDistributionPoint {
            distribution_point: CrlDistributionPoint {
                uris: vec!["https://revocation-test.example/1.0/crl".into()],
            },
            scope: None,
        }),
        revoked_certs: vec![RevokedCertParams {
            serial_number: SerialNumber::from(AGENT_SERIAL),
            revocation_time: datetime!(2026-01-01 0:00 UTC),
            reason_code: Some(RevocationReason::KeyCompromise),
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&ca, &ca_key)
    .unwrap();

    let empty_crl = CertificateRevocationListParams {
        this_update: datetime!(2026-01-01 0:00 UTC),
        next_update: datetime!(2036-01-01 0:00 UTC),
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: Vec::new(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&ca, &ca_key)
    .unwrap();

    let operator_crl = CertificateRevocationListParams {
        this_update: datetime!(2026-01-01 0:00 UTC),
        next_update: datetime!(2036-01-01 0:00 UTC),
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: SerialNumber::from(ALICE_SERIAL),
            revocation_time: datetime!(2026-01-01 0:00 UTC),
            reason_code: Some(RevocationReason::KeyCompromise),
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&ca, &ca_key)
    .unwrap();

    Pki {
        ca_pem: ca.pem(),
        crl_pem: crl.pem().unwrap(),
        empty_crl_pem: empty_crl.pem().unwrap(),
        operator_crl_pem: operator_crl.pem().unwrap(),
        server_cert_pem: server.pem(),
        server_key_pem: server_key.serialize_pem(),
        agent_identity_pem: format!("{}{}", agent.pem(), agent_key.serialize_pem()),
        alice_identity_pem: client_identity("alice@ops.local", ALICE_SERIAL, &ca, &ca_key),
        bob_identity_pem: client_identity("bob@ops.local", BOB_SERIAL, &ca, &ca_key),
    }
}

struct Site {
    dir: TempDir,
    pki: Pki,
    blocklist: PathBuf,
    /// alice's operator bearer token (wire format).
    operator_bearer: String,
}

impl Site {
    async fn new(blocklist_contents: Option<&str>) -> Self {
        let dir = TempDir::new().unwrap();
        let pki = mint_pki();
        for (name, body) in [
            ("ca.pem", &pki.ca_pem),
            ("server.crt", &pki.server_cert_pem),
            ("server.key", &pki.server_key_pem),
        ] {
            std::fs::write(dir.path().join(name), body).unwrap();
        }
        let blocklist = dir.path().join("blocklist.txt");
        if let Some(contents) = blocklist_contents {
            std::fs::write(&blocklist, contents).unwrap();
        }
        let operator_bearer = write_operators(&dir.path().join("operators.yaml"));
        let pool = migrations::open_and_migrate(&dir.path().join("locksmith.db"))
            .await
            .unwrap();
        let repo = AgentRepository::new(pool.clone());
        let (public_id, _) = repo
            .create("agent-r", None, None, None, None, None)
            .await
            .unwrap();
        repo.set_cert_identity(&public_id, Some("agent-r"))
            .await
            .unwrap();
        pool.close().await;
        Self {
            dir,
            pki,
            blocklist,
            operator_bearer,
        }
    }

    fn path(&self, name: &str) -> String {
        self.dir.path().join(name).display().to_string()
    }

    fn yaml(&self, revocation: &str) -> String {
        format!(
            r#"
listen:
  host: "127.0.0.1"
  port: 0
  admin_socket:
    path: "{sock}"
  auth_mode: mtls
  mtls:
    ca_bundle_path: "{ca}"
    server_cert_path: "{cert}"
    server_key_path: "{key}"
{revocation}
shutdown:
  drain_window_seconds: 5
operator_credentials_path: "{ops}"
database:
  path: "{db}"
"#,
            sock = self.path("admin.sock"),
            ca = self.path("ca.pem"),
            cert = self.path("server.crt"),
            key = self.path("server.key"),
            ops = self.path("operators.yaml"),
            db = self.path("locksmith.db"),
        )
    }

    fn client(&self) -> reqwest::Client {
        reqwest::Client::builder()
            .add_root_certificate(
                reqwest::Certificate::from_pem(self.pki.ca_pem.as_bytes()).unwrap(),
            )
            .identity(reqwest::Identity::from_pem(self.pki.agent_identity_pem.as_bytes()).unwrap())
            .build()
            .unwrap()
    }

    /// Agent listener on bearer; admin HTTPS on `auth_mode` with the
    /// operator CA bundle and `revocation` lines under its `mtls:` block.
    fn admin_yaml(&self, auth_mode: &str, revocation: &str) -> String {
        format!(
            r#"
listen:
  host: "127.0.0.1"
  port: 0
  admin_socket:
    path: "{sock}"
  admin_https:
    enabled: true
    host: "127.0.0.1"
    port: 0
    cert_path: "{cert}"
    key_path: "{key}"
    auth_mode: {auth_mode}
    mtls:
      ca_bundle_path: "{ca}"
{revocation}
shutdown:
  drain_window_seconds: 5
operator_credentials_path: "{ops}"
database:
  path: "{db}"
"#,
            sock = self.path("admin.sock"),
            ca = self.path("ca.pem"),
            cert = self.path("server.crt"),
            key = self.path("server.key"),
            ops = self.path("operators.yaml"),
            db = self.path("locksmith.db"),
        )
    }

    /// `operator_auth_failure` rows with `auth_method` mtls and decision
    /// denied, oldest first, as `(details.reason, details.serial_hex)`.
    /// Only a certificate that passed the handshake but failed validation
    /// leaves a `reason` other than `unknown_cert_identity`.
    async fn operator_cert_failures(&self) -> Vec<(String, Option<String>)> {
        let pool = migrations::open_and_migrate(&self.dir.path().join("locksmith.db"))
            .await
            .unwrap();
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT details FROM audit WHERE event = 'operator_auth_failure' \
             AND decision = 'denied' AND auth_method = 'mtls' ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        pool.close().await;
        rows.into_iter()
            .map(|(details,)| {
                let d: serde_json::Value = serde_json::from_str(&details).unwrap();
                (
                    d["reason"].as_str().unwrap().to_string(),
                    d["serial_hex"].as_str().map(str::to_string),
                )
            })
            .collect()
    }

    fn operator_client(&self, identity_pem: Option<&str>) -> reqwest::Client {
        let mut builder = reqwest::Client::builder().add_root_certificate(
            reqwest::Certificate::from_pem(self.pki.ca_pem.as_bytes()).unwrap(),
        );
        if let Some(pem) = identity_pem {
            builder = builder.identity(reqwest::Identity::from_pem(pem.as_bytes()).unwrap());
        }
        builder.build().unwrap()
    }

    fn alice(&self) -> reqwest::Client {
        self.operator_client(Some(&self.pki.alice_identity_pem))
    }

    fn bob(&self) -> reqwest::Client {
        self.operator_client(Some(&self.pki.bob_identity_pem))
    }
}

/// alice and bob, each bound to an operator certificate CN; returns
/// alice's bearer token.
fn write_operators(p: &Path) -> String {
    let mut yaml = String::from("operators:\n");
    let mut alice_bearer = None;
    for (name, cn) in [("alice", "alice@ops.local"), ("bob", "bob@ops.local")] {
        let op = token::StructuredToken::generate(token::TokenNamespace::Operator);
        let hash =
            argon2_helper::hash(&secrecy::SecretString::from(op.secret.expose().to_string()))
                .unwrap();
        yaml.push_str(&format!(
            "  - name: {name}\n    public_id: \"{}\"\n    token_hash: \"{hash}\"\n    cert_identity: \"{cn}\"\n",
            op.public_id.as_str()
        ));
        alice_bearer.get_or_insert_with(|| op.wire_format());
    }
    std::fs::write(p, yaml).unwrap();
    alice_bearer.unwrap()
}

struct Running {
    coord: agent_locksmith::shutdown::ShutdownCoordinator,
    handle: tokio::task::JoinHandle<Result<(), daemon::DaemonError>>,
    port: u16,
    admin_https_port: Option<u16>,
}

impl Running {
    async fn start(yaml: &str) -> Self {
        let cfg = parse_config_str(yaml).expect("config parses");
        let started = daemon::start_with_drain_window(cfg, Duration::from_secs(5))
            .await
            .expect("daemon starts");
        Self {
            coord: started.coord,
            port: started.addrs.agent.port(),
            admin_https_port: started.addrs.admin_https.map(|a| a.port()),
            handle: started.handle,
        }
    }

    async fn tools_status(&self, client: &reqwest::Client) -> u16 {
        client
            .get(format!("https://127.0.0.1:{}/tools", self.port))
            .send()
            .await
            .expect("request reaches the agent listener")
            .status()
            .as_u16()
    }

    /// `GET /admin/operator/agents` over admin HTTPS: the status and the
    /// error envelope's `error` code (None on success).
    async fn operator_agents(
        &self,
        client: &reqwest::Client,
        bearer: Option<&str>,
    ) -> (u16, Option<String>) {
        let port = self.admin_https_port.expect("admin HTTPS bound");
        let mut req = client.get(format!("https://127.0.0.1:{port}/admin/operator/agents"));
        if let Some(token) = bearer {
            req = req.bearer_auth(token);
        }
        let resp = req.send().await.expect("request reaches admin HTTPS");
        let status = resp.status().as_u16();
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        let code = body["error"]["code"].as_str().map(str::to_string);
        (status, code)
    }

    async fn stop(self) {
        self.coord.trigger();
        tokio::time::timeout(Duration::from_secs(6), self.handle)
            .await
            .expect("daemon exits")
            .expect("join")
            .expect("clean shutdown");
    }
}

#[tokio::test]
async fn blocklisted_serial_is_refused_from_startup() {
    let site = Site::new(Some(&format!("# test\n{AGENT_SERIAL_HEX}\n"))).await;
    let yaml = site.yaml(&format!(
        "    blocklist_path: \"{}\"",
        site.blocklist.display()
    ));
    let daemon = Running::start(&yaml).await;
    assert_eq!(daemon.tools_status(&site.client()).await, 401);
    daemon.stop().await;
}

#[tokio::test]
async fn serial_revoked_while_running_is_refused_after_reload() {
    let site = Site::new(Some("# no revocations yet\n")).await;
    let yaml = site.yaml(&format!(
        "    blocklist_path: \"{}\"\n    blocklist_reload_interval_seconds: 1",
        site.blocklist.display()
    ));
    let daemon = Running::start(&yaml).await;
    let client = site.client();
    assert_eq!(daemon.tools_status(&client).await, 200, "positive control");

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_locksmith"))
        .args(["mtls", "revoke", AGENT_SERIAL_HEX, "--blocklist-path"])
        .arg(&site.blocklist)
        .args(["--reason", "revocation test"])
        .output()
        .unwrap();
    assert!(out.status.success(), "locksmith mtls revoke succeeds");

    // The same pooled connection must stop authenticating once the
    // daemon reloads the file.
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let status = daemon.tools_status(&client).await;
        if status == 401 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "revoked serial still authenticated (status {status})"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    daemon.stop().await;
}

#[tokio::test]
async fn crl_revoked_serial_is_refused() {
    let site = Site::new(None).await;
    let crl = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ca.crl"))
        .respond_with(ResponseTemplate::new(200).set_body_string(site.pki.crl_pem.clone()))
        .mount(&crl)
        .await;
    let yaml = site.yaml(&format!("    crl_url: \"{}/ca.crl\"", crl.uri()));
    let daemon = Running::start(&yaml).await;
    assert_eq!(daemon.tools_status(&site.client()).await, 401);
    daemon.stop().await;
}

#[tokio::test]
async fn crl_from_an_untrusted_signer_is_not_applied() {
    // A trusted CRL is in force; later fetches return a CRL from another
    // CA that lists this agent's serial. It must not change the decision.
    let site = Site::new(None).await;
    let impostor = mint_pki(); // same serial, different CA
    let crl = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ca.crl"))
        .respond_with(ResponseTemplate::new(200).set_body_string(site.pki.empty_crl_pem.clone()))
        .up_to_n_times(1)
        .mount(&crl)
        .await;
    Mock::given(method("GET"))
        .and(path("/ca.crl"))
        .respond_with(ResponseTemplate::new(200).set_body_string(impostor.crl_pem))
        .mount(&crl)
        .await;
    let yaml = site.yaml(&format!(
        "    crl_url: \"{}/ca.crl\"\n    crl_refresh_interval_seconds: 1",
        crl.uri()
    ));
    let daemon = Running::start(&yaml).await;
    let client = site.client();
    assert_eq!(daemon.tools_status(&client).await, 200, "positive control");
    // Let at least two refreshes fetch the impostor CRL.
    let deadline = Instant::now() + Duration::from_secs(3);
    while crl.received_requests().await.unwrap().len() < 3 {
        assert!(Instant::now() < deadline, "CRL refresh did not run");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        daemon.tools_status(&client).await,
        200,
        "a CRL not signed by our CA must not change revocation state"
    );
    daemon.stop().await;
}

#[tokio::test]
async fn last_good_crl_survives_a_restart_while_the_ca_is_down() {
    let site = Site::new(None).await;
    let crl = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ca.crl"))
        .respond_with(ResponseTemplate::new(200).set_body_string(site.pki.crl_pem.clone()))
        .up_to_n_times(1)
        .mount(&crl)
        .await;
    Mock::given(method("GET"))
        .and(path("/ca.crl"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&crl)
        .await;
    let yaml = site.yaml(&format!("    crl_url: \"{}/ca.crl\"", crl.uri()));
    let daemon = Running::start(&yaml).await;
    assert_eq!(daemon.tools_status(&site.client()).await, 401);
    daemon.stop().await;

    let restarted = Running::start(&yaml).await;
    assert_eq!(
        restarted.tools_status(&site.client()).await,
        401,
        "the cached CRL stays in force when the CA is unreachable"
    );
    restarted.stop().await;
}

#[tokio::test]
async fn mtls_is_refused_until_a_crl_is_in_force() {
    // First start with the CA down and no cache: no CRL has ever been
    // applied, so revocation cannot be checked and mTLS is refused.
    let site = Site::new(None).await;
    let crl = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ca.crl"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .mount(&crl)
        .await;
    Mock::given(method("GET"))
        .and(path("/ca.crl"))
        .respond_with(ResponseTemplate::new(200).set_body_string(site.pki.empty_crl_pem.clone()))
        .mount(&crl)
        .await;
    let yaml = site.yaml(&format!(
        "    crl_url: \"{}/ca.crl\"\n    crl_refresh_interval_seconds: 1",
        crl.uri()
    ));
    let daemon = Running::start(&yaml).await;
    let client = site.client();
    assert_eq!(
        daemon.tools_status(&client).await,
        401,
        "no CRL in force: the certificate's revocation status is unknown"
    );

    // Once the CA answers, the retry applies the CRL and the same
    // client authenticates.
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let status = daemon.tools_status(&client).await;
        if status == 200 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "still refused after the CRL became available (status {status})"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    daemon.stop().await;
}

// ---- admin HTTPS: operator certificates and the blocklist ----

#[tokio::test]
async fn admin_https_blocklisted_operator_is_refused_and_reload_applies() {
    let site = Site::new(Some(&format!("# test\n{ALICE_SERIAL_HEX}\n"))).await;
    let yaml = site.admin_yaml(
        "mtls",
        &format!(
            "      blocklist_path: \"{}\"\n      blocklist_reload_interval_seconds: 1",
            site.blocklist.display()
        ),
    );
    let daemon = Running::start(&yaml).await;
    assert_eq!(
        daemon.operator_agents(&site.alice(), None).await,
        (401, Some("invalid_credential".into())),
        "blocklisted from startup"
    );
    assert_eq!(
        site.operator_cert_failures().await,
        vec![(
            "revoked_by_blocklist".to_string(),
            Some(ALICE_SERIAL_HEX.to_string())
        )],
        "one audit row names the reason and serial"
    );
    let bob = site.bob();
    assert_eq!(
        daemon.operator_agents(&bob, None).await.0,
        200,
        "an unlisted operator certificate from the same CA"
    );

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_locksmith"))
        .args(["mtls", "revoke", BOB_SERIAL_HEX, "--blocklist-path"])
        .arg(&site.blocklist)
        .args(["--reason", "revocation test"])
        .output()
        .unwrap();
    assert!(out.status.success(), "locksmith mtls revoke succeeds");

    // Reload interval 1 s, plus 5 s margin.
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let got = daemon.operator_agents(&bob, None).await;
        if got.0 == 401 {
            assert_eq!(got.1.as_deref(), Some("invalid_credential"));
            let rows = site.operator_cert_failures().await;
            assert_eq!(
                rows.last(),
                Some(&(
                    "revoked_by_blocklist".to_string(),
                    Some(BOB_SERIAL_HEX.to_string())
                ))
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "revoked operator still authenticated (status {})",
            got.0
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    daemon.stop().await;
}

#[tokio::test]
async fn admin_https_both_mode_refuses_a_blocklisted_certificate_even_with_a_bearer() {
    let site = Site::new(Some(&format!("{ALICE_SERIAL_HEX}\n"))).await;
    let yaml = site.admin_yaml(
        "both",
        &format!("      blocklist_path: \"{}\"", site.blocklist.display()),
    );
    let daemon = Running::start(&yaml).await;
    let bearer = site.operator_bearer.clone();
    assert_eq!(
        daemon.operator_agents(&site.alice(), Some(&bearer)).await,
        (401, Some("invalid_credential".into())),
        "a refused certificate is not retried with the bearer token"
    );
    assert_eq!(
        site.operator_cert_failures().await,
        vec![(
            "revoked_by_blocklist".to_string(),
            Some(ALICE_SERIAL_HEX.to_string())
        )]
    );
    assert_eq!(daemon.operator_agents(&site.bob(), None).await.0, 200);
    assert_eq!(
        daemon
            .operator_agents(&site.operator_client(None), Some(&bearer))
            .await
            .0,
        200,
        "bearer without a certificate still works under both"
    );
    daemon.stop().await;
}

#[tokio::test]
async fn admin_https_missing_blocklist_file_is_empty() {
    let site = Site::new(None).await;
    assert!(!site.blocklist.exists());
    let yaml = site.admin_yaml(
        "mtls",
        &format!("      blocklist_path: \"{}\"", site.blocklist.display()),
    );
    let daemon = Running::start(&yaml).await;
    assert_eq!(daemon.operator_agents(&site.alice(), None).await.0, 200);
    daemon.stop().await;
}

// ---- admin HTTPS: operator certificates and the CRL ----

/// A CRL distribution point that serves `body` on every fetch.
async fn crl_server_serving(body: &str) -> MockServer {
    let crl = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ca.crl"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body.to_string()))
        .mount(&crl)
        .await;
    crl
}

fn crl_lines(crl: &MockServer, refresh_seconds: Option<u64>) -> String {
    let mut lines = format!("      crl_url: \"{}/ca.crl\"", crl.uri());
    if let Some(s) = refresh_seconds {
        lines.push_str(&format!("\n      crl_refresh_interval_seconds: {s}"));
    }
    lines
}

#[tokio::test]
async fn admin_https_crl_revoked_operator_is_refused() {
    let site = Site::new(None).await;
    let crl = crl_server_serving(&site.pki.operator_crl_pem).await;
    let yaml = site.admin_yaml("mtls", &crl_lines(&crl, None));
    let daemon = Running::start(&yaml).await;
    assert_eq!(
        daemon.operator_agents(&site.alice(), None).await,
        (401, Some("invalid_credential".into())),
        "serial on the operator CA's CRL"
    );
    assert_eq!(
        site.operator_cert_failures().await,
        vec![(
            "revoked_by_crl".to_string(),
            Some(ALICE_SERIAL_HEX.to_string())
        )],
        "one audit row names the reason and serial"
    );
    assert_eq!(
        daemon.operator_agents(&site.bob(), None).await.0,
        200,
        "an operator certificate the CRL does not list"
    );
    daemon.stop().await;
}

#[tokio::test]
async fn admin_https_both_mode_refuses_a_crl_revoked_certificate_even_with_a_bearer() {
    let site = Site::new(None).await;
    let crl = crl_server_serving(&site.pki.operator_crl_pem).await;
    let yaml = site.admin_yaml("both", &crl_lines(&crl, None));
    let daemon = Running::start(&yaml).await;
    let bearer = site.operator_bearer.clone();
    assert_eq!(
        daemon.operator_agents(&site.alice(), Some(&bearer)).await,
        (401, Some("invalid_credential".into())),
        "a CRL-revoked certificate is not retried with the bearer token"
    );
    assert_eq!(
        site.operator_cert_failures().await,
        vec![(
            "revoked_by_crl".to_string(),
            Some(ALICE_SERIAL_HEX.to_string())
        )]
    );
    assert_eq!(daemon.operator_agents(&site.bob(), None).await.0, 200);
    daemon.stop().await;
}

#[tokio::test]
async fn admin_https_crl_from_an_untrusted_signer_is_not_applied() {
    // A trusted CRL is in force; later fetches return a CRL from another
    // CA that lists alice's serial. It must not change the decision.
    let site = Site::new(None).await;
    let impostor = mint_pki(); // same operator serials, different CA
    let crl = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ca.crl"))
        .respond_with(ResponseTemplate::new(200).set_body_string(site.pki.empty_crl_pem.clone()))
        .up_to_n_times(1)
        .mount(&crl)
        .await;
    Mock::given(method("GET"))
        .and(path("/ca.crl"))
        .respond_with(ResponseTemplate::new(200).set_body_string(impostor.operator_crl_pem))
        .mount(&crl)
        .await;
    let yaml = site.admin_yaml("mtls", &crl_lines(&crl, Some(1)));
    let daemon = Running::start(&yaml).await;
    let alice = site.alice();
    assert_eq!(
        daemon.operator_agents(&alice, None).await.0,
        200,
        "positive control"
    );
    // Let at least two refreshes fetch the impostor CRL.
    let deadline = Instant::now() + Duration::from_secs(4);
    while crl.received_requests().await.unwrap().len() < 3 {
        assert!(Instant::now() < deadline, "CRL refresh did not run");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        daemon.operator_agents(&alice, None).await.0,
        200,
        "a CRL not signed by the operator CA must not change revocation state"
    );
    assert!(
        site.operator_cert_failures().await.is_empty(),
        "no refusal, so no audit row"
    );
    daemon.stop().await;
}

#[tokio::test]
async fn admin_https_operator_certificates_are_refused_until_a_crl_is_in_force() {
    // First start with the CA down and no cache: no CRL has ever been
    // applied, so every operator certificate is refused. The bearer token
    // still works under `both`.
    let site = Site::new(None).await;
    let crl = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ca.crl"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&crl)
        .await;
    let yaml = site.admin_yaml("both", &crl_lines(&crl, Some(1)));
    let daemon = Running::start(&yaml).await;
    let (alice, bob) = (site.alice(), site.bob());
    for (who, client) in [("alice", &alice), ("bob", &bob)] {
        assert_eq!(
            daemon.operator_agents(client, None).await,
            (401, Some("invalid_credential".into())),
            "{who}: no CRL in force, so revocation status is unknown"
        );
    }
    assert_eq!(
        site.operator_cert_failures().await,
        vec![
            ("crl_unavailable".to_string(), None),
            ("crl_unavailable".to_string(), None)
        ],
        "one row per refused certificate, with no serial"
    );
    let bearer = site.operator_bearer.clone();
    assert_eq!(
        daemon
            .operator_agents(&site.operator_client(None), Some(&bearer))
            .await
            .0,
        200,
        "bearer without a certificate is unaffected"
    );

    // Once the CA answers, the retry applies the CRL and the same
    // clients authenticate (bob) or stay refused (alice, revoked).
    crl.reset().await;
    Mock::given(method("GET"))
        .and(path("/ca.crl"))
        .respond_with(ResponseTemplate::new(200).set_body_string(site.pki.operator_crl_pem.clone()))
        .mount(&crl)
        .await;
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let status = daemon.operator_agents(&bob, None).await.0;
        if status == 200 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "still refused after the CRL became available (status {status})"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(daemon.operator_agents(&alice, None).await.0, 401);
    assert_eq!(
        site.operator_cert_failures().await.last(),
        Some(&(
            "revoked_by_crl".to_string(),
            Some(ALICE_SERIAL_HEX.to_string())
        )),
        "once the CRL applies, the refusal names the revocation"
    );
    daemon.stop().await;
}

#[tokio::test]
async fn admin_https_last_good_crl_survives_a_restart_while_the_ca_is_down() {
    let site = Site::new(None).await;
    let crl = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ca.crl"))
        .respond_with(ResponseTemplate::new(200).set_body_string(site.pki.operator_crl_pem.clone()))
        .up_to_n_times(1)
        .mount(&crl)
        .await;
    Mock::given(method("GET"))
        .and(path("/ca.crl"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&crl)
        .await;
    let yaml = site.admin_yaml("mtls", &crl_lines(&crl, None));
    let daemon = Running::start(&yaml).await;
    assert_eq!(daemon.operator_agents(&site.alice(), None).await.0, 401);
    // The CRL is applied before the cache is written, so wait for it.
    let cache = site.dir.path().join("admin-mtls-crl-cache.pem");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !cache.exists() {
        assert!(Instant::now() < deadline, "last good CRL not cached");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    daemon.stop().await;
    assert!(
        !site.dir.path().join("mtls-crl-cache.pem").exists(),
        "admin HTTPS keeps its own cache, apart from the agent listener's"
    );

    let restarted = Running::start(&yaml).await;
    assert_eq!(
        restarted.operator_agents(&site.alice(), None).await,
        (401, Some("invalid_credential".into())),
        "the cached CRL stays in force when the CA is unreachable"
    );
    assert_eq!(
        restarted.operator_agents(&site.bob(), None).await.0,
        200,
        "the cached CRL is in force, so unrevoked certificates authenticate"
    );
    restarted.stop().await;
}
