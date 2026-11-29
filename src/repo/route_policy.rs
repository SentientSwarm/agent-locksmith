//! Route request policy repository (AGENT-412, migration 0030).
//!
//! One optional [`RequestPolicy`] per HTTP tool or model route, kept in
//! `route_request_policies` so route PUT, disable/enable, key rotation, a
//! backend switch and a seed reload (all of which update the
//! `registrations` row in place) leave it untouched (spec Choices C3, C11).
//! The row goes only with `clear` or with the route itself (FK cascade).
//!
//! Writes copy `AgentCredentialRepository::set_method_policy`: one
//! `BEGIN IMMEDIATE` transaction that re-reads the route, so a write never
//! lands on a route that changed kind, protocol or existence underneath it.
//! A stored value is re-validated at read ([`StoredRoutePolicy::parse`]) and
//! an invalid one is reported as such, never as "no policy" (C10).

use crate::request_policy::RequestPolicy;
use sqlx::SqlitePool;

#[derive(Debug, thiserror::Error)]
pub enum RoutePolicyError {
    /// No registration by that name. Wire: 404 `unknown_name`.
    #[error("registration not found")]
    UnknownName,
    /// An infra registration or a non-HTTP (native MCP) route: neither has
    /// an `/api/<route>` surface to police. Wire: 400
    /// `request_policy_unsupported`.
    #[error("request policies apply only to HTTP tool and model routes")]
    Unsupported,
    /// The policy failed [`RequestPolicy::validate`]. Wire: 400
    /// `invalid_request_policy`.
    #[error("invalid request policy")]
    InvalidPolicy,
    /// Another writer held the database past the busy timeout; nothing was
    /// written. Retry.
    #[error("the database is busy; retry")]
    Busy,
    #[error("sqlx: {0}")]
    Sqlx(sqlx::Error),
}

impl From<sqlx::Error> for RoutePolicyError {
    fn from(e: sqlx::Error) -> Self {
        // SQLITE_BUSY and its extended codes (BUSY_RECOVERY, BUSY_SNAPSHOT,
        // BUSY_TIMEOUT) all have 5 as their primary code.
        let busy = e
            .as_database_error()
            .and_then(|d| d.code())
            .and_then(|c| c.parse::<i32>().ok())
            .is_some_and(|c| c & 0xff == 5);
        if busy {
            RoutePolicyError::Busy
        } else {
            RoutePolicyError::Sqlx(e)
        }
    }
}

/// A persisted policy as read back: valid, or present but unusable (it no
/// longer parses or validates), which callers must fail closed on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredRoutePolicy {
    Valid(RequestPolicy),
    Invalid,
}

impl StoredRoutePolicy {
    /// Parse and re-validate a stored `policy` column.
    pub fn parse(raw: &str) -> Self {
        match serde_json::from_str::<RequestPolicy>(raw) {
            Ok(p) if p.validate() => StoredRoutePolicy::Valid(p),
            _ => StoredRoutePolicy::Invalid,
        }
    }
}

#[derive(Clone)]
pub struct RoutePolicyRepository {
    pool: SqlitePool,
}

impl RoutePolicyRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    /// Replace the route's whole policy. Validates before writing.
    pub async fn set(&self, route: &str, policy: &RequestPolicy) -> Result<(), RoutePolicyError> {
        if !policy.validate() {
            return Err(RoutePolicyError::InvalidPolicy);
        }
        let json = serde_json::to_string(policy).map_err(|_| RoutePolicyError::InvalidPolicy)?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        check_target(&mut tx, route).await?;
        sqlx::query(
            "INSERT INTO route_request_policies(registration, policy, updated_at) VALUES(?,?,?) \
             ON CONFLICT(registration) DO UPDATE SET policy = excluded.policy, \
             updated_at = excluded.updated_at",
        )
        .bind(route)
        .bind(json)
        .bind(unix_now())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Remove the route's policy. `true` when one was removed.
    pub async fn clear(&self, route: &str) -> Result<bool, RoutePolicyError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        check_target(&mut tx, route).await?;
        let done = sqlx::query("DELETE FROM route_request_policies WHERE registration = ?")
            .bind(route)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(done.rows_affected() > 0)
    }

    /// The route's stored policy, if any. Does not check the route itself.
    pub async fn get(&self, route: &str) -> Result<Option<StoredRoutePolicy>, RoutePolicyError> {
        let raw: Option<String> =
            sqlx::query_scalar("SELECT policy FROM route_request_policies WHERE registration = ?")
                .bind(route)
                .fetch_optional(&self.pool)
                .await?;
        Ok(raw.as_deref().map(StoredRoutePolicy::parse))
    }
}

/// The route exists and is an HTTP tool or model route (C15).
async fn check_target(
    tx: &mut sqlx::SqliteConnection,
    route: &str,
) -> Result<(), RoutePolicyError> {
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT kind, protocol FROM registrations WHERE name = ?")
            .bind(route)
            .fetch_optional(&mut *tx)
            .await?;
    match row {
        None => Err(RoutePolicyError::UnknownName),
        Some((kind, protocol))
            if matches!(kind.as_str(), "tool" | "model") && protocol == "http" =>
        {
            Ok(())
        }
        Some(_) => Err(RoutePolicyError::Unsupported),
    }
}

fn unix_now() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
