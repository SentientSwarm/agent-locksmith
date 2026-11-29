//! Current lifecycle, policy and selection are read from one SQLite snapshot.
use super::{AuthSpec, Catalog, Kind, Protocol, Registration, RegistrationRepository, repo};
use crate::auth_v2::AgentIdentity;
use sqlx::Row;

pub struct HttpAdmission {
    pub registration: Registration,
    pub account: Option<AuthSpec>,
    pub method_policy: Option<crate::method_policy::MethodPolicy>,
    /// The route's request policy (AGENT-412): `None` when it has none,
    /// else valid or present-but-invalid (which fails closed, C10). Read only
    /// for `protocol = http` rows; always `None` on native MCP rows. Boxed:
    /// native dispatch holds admissions across deeply nested futures, and an
    /// inline policy overflowed the debug daemon's stack during observation
    /// refresh (native_dispatch_process_test refresh::).
    pub request_policy: Option<Box<crate::repo::route_policy::StoredRoutePolicy>>,
    pub agent_active: bool,
    pub grant: Result<(), &'static str>,
    pub instance: String,
    pub revision: i64,
    pub epoch: i64,
}
#[derive(Debug)]
pub struct AdmissionUnavailable;

impl RegistrationRepository {
    pub async fn http_admissions(
        &self,
        identity: &AgentIdentity,
        name: Option<&str>,
    ) -> Result<Vec<HttpAdmission>, AdmissionUnavailable> {
        self.admissions(identity, name, Protocol::Http).await
    }
    pub async fn native_admissions(
        &self,
        identity: &AgentIdentity,
        name: Option<&str>,
    ) -> Result<Vec<HttpAdmission>, AdmissionUnavailable> {
        self.admissions(identity, name, Protocol::McpStreamableHttp)
            .await
    }
    async fn admissions(
        &self,
        identity: &AgentIdentity,
        name: Option<&str>,
        protocol: Protocol,
    ) -> Result<Vec<HttpAdmission>, AdmissionUnavailable> {
        let mut connection = self
            .pool
            .acquire()
            .await
            .map_err(|_| AdmissionUnavailable)?;
        self.admissions_on(&mut connection, identity, name, protocol)
            .await
    }
    pub(crate) async fn admissions_on(
        &self,
        connection: &mut sqlx::SqliteConnection,
        identity: &AgentIdentity,
        name: Option<&str>,
        protocol: Protocol,
    ) -> Result<Vec<HttpAdmission>, AdmissionUnavailable> {
        let rows = sqlx::query(
            "SELECT r.*, a.id AS current_agent_id, a.mcp_epoch, \
             i.instance_id, i.revision, a.revoked_at, a.expires_at, a.grants_reviewed, \
             a.tool_allowlist, a.tool_denylist, b.auth_spec AS selected_auth, p.policy AS method_policy, \
             q.policy AS request_policy \
             FROM registrations r JOIN registration_instances i ON i.name=r.name \
             LEFT JOIN agents a ON a.id = ? AND a.public_id = ? \
             LEFT JOIN agent_credential_overrides b ON b.agent_id=a.id AND b.registration=r.name \
             LEFT JOIN binding_method_policies p ON p.agent_id=b.agent_id AND p.registration=b.registration \
             LEFT JOIN route_request_policies q ON q.registration=r.name \
             WHERE (? IS NULL OR r.name=?) AND r.protocol=? \
             AND r.kind IN ('tool','model') ORDER BY r.name",
        )
        .bind(identity.id)
        .bind(&identity.public_id)
        .bind(name)
        .bind(name)
        .bind(protocol.as_str())
        .fetch_all(connection)
        .await
        .map_err(|_| AdmissionUnavailable)?;
        snapshots(rows, identity, name.is_some())
    }
}
fn snapshots(
    rows: Vec<sqlx::sqlite::SqliteRow>,
    identity: &AgentIdentity,
    selected: bool,
) -> Result<Vec<HttpAdmission>, AdmissionUnavailable> {
    let snapshots = rows.into_iter().map(|row| snapshot(row, identity));
    if selected {
        snapshots.collect()
    } else {
        Ok(snapshots.filter_map(Result::ok).collect())
    }
}
fn snapshot(
    row: sqlx::sqlite::SqliteRow,
    identity: &AgentIdentity,
) -> Result<HttpAdmission, AdmissionUnavailable> {
    let mut current = identity.clone();
    current.tool_allowlist = if row
        .get::<Option<bool>, _>("grants_reviewed")
        .unwrap_or(false)
    {
        list(&row, "tool_allowlist")?
    } else {
        None
    };
    current.tool_denylist = list(&row, "tool_denylist")?;
    Ok(HttpAdmission {
        grant: current.allows_tool(&row.get::<String, _>("name")),
        agent_active: active(&row),
        method_policy: row
            .get::<Option<String>, _>("method_policy")
            .map(|s| {
                serde_json::from_str::<crate::method_policy::MethodPolicy>(&s)
                    .map_err(|_| AdmissionUnavailable)
                    .and_then(|p| {
                        if p.validate() {
                            Ok(p)
                        } else {
                            Err(AdmissionUnavailable)
                        }
                    })
            })
            .transpose()?,
        request_policy: if row.get::<String, _>("protocol") == Protocol::Http.as_str() {
            row.get::<Option<String>, _>("request_policy")
                .map(|s| Box::new(crate::repo::route_policy::StoredRoutePolicy::parse(&s)))
        } else {
            None
        },
        account: row
            .get::<Option<String>, _>("selected_auth")
            .map(|s| serde_json::from_str(&s).map_err(|_| AdmissionUnavailable))
            .transpose()?,
        instance: row.get("instance_id"),
        revision: row.get("revision"),
        epoch: row.get::<Option<i64>, _>("mcp_epoch").unwrap_or_default(),
        registration: repo::row_to_registration(row).map_err(|_| AdmissionUnavailable)?,
    })
}
fn active(row: &sqlx::sqlite::SqliteRow) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    row.get::<Option<i64>, _>("current_agent_id").is_some()
        && row.get::<Option<i64>, _>("revoked_at").is_none()
        && row
            .get::<Option<i64>, _>("expires_at")
            .is_none_or(|t| t > now)
}
fn list(
    row: &sqlx::sqlite::SqliteRow,
    name: &str,
) -> Result<Option<Vec<String>>, AdmissionUnavailable> {
    row.get::<Option<String>, _>(name)
        .map(|s| serde_json::from_str(&s).map_err(|_| AdmissionUnavailable))
        .transpose()
}
/// Full contents, not coarse timestamps. Activation is not credential readiness.
pub fn activation(registration: &Registration, catalog: Option<&Catalog>) -> &'static str {
    if registration.disabled {
        return "disabled";
    }
    if catalog
        .and_then(|c| c.lookup_any(&registration.name))
        .is_some_and(|r| r.as_ref() == registration)
    {
        "active"
    } else {
        "pending"
    }
}
impl HttpAdmission {
    /// Listed in `/tools`, `/models` and the personalized `/skill`. A route
    /// whose stored request policy is invalid fails every request closed
    /// (AGENT-412 C10), so it is not advertised either.
    pub fn discoverable(&self, kind: Kind, catalog: &Catalog) -> bool {
        self.agent_active
            && self.grant.is_ok()
            && self.registration.kind == kind
            && activation(&self.registration, Some(catalog)) == "active"
            && !matches!(
                self.request_policy.as_deref(),
                Some(crate::repo::route_policy::StoredRoutePolicy::Invalid)
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registrations::{McpConfig, api::list_public};
    use crate::repo::route_policy::StoredRoutePolicy;

    async fn fixture() -> (tempfile::TempDir, RegistrationRepository, AgentIdentity) {
        let dir = tempfile::TempDir::new().unwrap();
        let pool = crate::migrations::open_and_migrate(&dir.path().join("l.db"))
            .await
            .unwrap();
        let repo = RegistrationRepository::new(pool.clone());
        let mut native = Registration::new(
            "native".into(),
            Kind::Tool,
            String::new(),
            "https://example.com/mcp".into(),
            AuthSpec::None,
        );
        native.protocol = Protocol::McpStreamableHttp;
        native.mcp = Some(
            serde_json::from_value::<McpConfig>(
                serde_json::json!({ "protocol_version": "2025-11-25" }),
            )
            .unwrap(),
        );
        repo.create(&native).await.unwrap();
        let http = Registration::new(
            "web".into(),
            Kind::Tool,
            String::new(),
            "https://api.example".into(),
            AuthSpec::None,
        );
        repo.create(&http).await.unwrap();
        let names = ["native".to_string(), "web".to_string()];
        let (public_id, _) = crate::repo::AgentRepository::new(pool.clone())
            .create_reviewed("a1", None, Some(&names), None, None, None)
            .await
            .unwrap();
        let id: i64 = sqlx::query_scalar("SELECT id FROM agents WHERE public_id = ?")
            .bind(&public_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        let identity = AgentIdentity {
            id,
            public_id,
            name: "a1".into(),
            tool_allowlist: Some(names.to_vec()),
            tool_denylist: None,
        };
        (dir, repo, identity)
    }

    /// What native admission and native discovery expose, for comparing two
    /// reads.
    async fn native_view(
        repo: &RegistrationRepository,
        identity: &AgentIdentity,
    ) -> (Vec<String>, Vec<serde_json::Value>) {
        let rows = repo.native_admissions(identity, None).await.unwrap();
        assert!(rows.iter().all(|r| r.request_policy.is_none()));
        let view = rows
            .iter()
            .map(|r| {
                format!(
                    "{} {:?} {} {:?} {}",
                    r.registration.name, r.grant, r.agent_active, r.account, r.instance
                )
            })
            .collect();
        let catalog = Catalog::from_repo(repo).await.unwrap();
        let listed = list_public(repo, &catalog, Kind::Tool, Some(identity))
            .await
            .unwrap()
            .into_iter()
            .filter(|v| v["type"] == "mcp")
            .collect();
        (view, listed)
    }

    async fn listed_names(repo: &RegistrationRepository, identity: &AgentIdentity) -> Vec<String> {
        let catalog = Catalog::from_repo(repo).await.unwrap();
        list_public(repo, &catalog, Kind::Tool, Some(identity))
            .await
            .unwrap()
            .iter()
            .map(|v| v["name"].as_str().unwrap().to_owned())
            .collect()
    }

    /// AGENT-412 F-005: a stale `route_request_policies` row on a native MCP
    /// route (possible only with the 0030 protocol trigger gone) changes
    /// nothing that native admission or discovery reads, while an HTTP
    /// route's policy is carried in the same snapshot.
    #[tokio::test]
    async fn native_rows_ignore_a_route_policy_and_http_rows_carry_it() {
        let (_dir, repo, identity) = fixture().await;
        let before = native_view(&repo, &identity).await;
        assert_eq!(before.0.len(), 1);
        assert!(
            before.1.iter().any(|v| v["name"] == "native"),
            "{:?}",
            before.1
        );
        sqlx::query("DROP TRIGGER registration_protocol_change_request_policy")
            .execute(&repo.pool)
            .await
            .unwrap();
        let policy = r#"{"allow":[{"methods":["GET"],"path":"/x"}],"deny":[]}"#;
        for name in ["native", "web"] {
            sqlx::query(
                "INSERT INTO route_request_policies (registration, policy, updated_at) \
                 VALUES (?, ?, 0)",
            )
            .bind(name)
            .bind(policy)
            .execute(&repo.pool)
            .await
            .unwrap();
        }
        assert_eq!(native_view(&repo, &identity).await, before);
        let web = repo.http_admissions(&identity, Some("web")).await.unwrap();
        assert!(matches!(
            web[0].request_policy.as_deref(),
            Some(StoredRoutePolicy::Valid(_))
        ));
        assert_eq!(listed_names(&repo, &identity).await, ["web", "native"]);
        sqlx::query("UPDATE route_request_policies SET policy = 'not json'")
            .execute(&repo.pool)
            .await
            .unwrap();
        let web = repo.http_admissions(&identity, Some("web")).await.unwrap();
        assert_eq!(
            web[0].request_policy.as_deref(),
            Some(&StoredRoutePolicy::Invalid)
        );
        assert_eq!(native_view(&repo, &identity).await, before);
        // AGENT-412 F-006 (C10): the HTTP route fails closed, so discovery
        // stops advertising it.
        assert_eq!(listed_names(&repo, &identity).await, ["native"]);
    }
}
