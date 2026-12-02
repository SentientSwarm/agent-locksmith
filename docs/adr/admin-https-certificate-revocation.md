# ADR-admin-https-certificate-revocation: Check operator certificates on admin HTTPS against their own blocklist and CRL

Status: Accepted  
Date: 2026-12-02 (decided in AGENT-496)

## Context

Operators can reach the admin API over HTTPS with a client certificate, when
`listen.admin_https.auth_mode` is `mtls` or `both`. Through 3.0.1 the
validator for those certificates was built from the operator CA bundle alone.
It checked the chain and mapped the certificate to an operator through
`cert_identity`, but no CRL or blocklist applied. An operator certificate
stayed accepted until it expired, or until its operator record or the operator
CA bundle changed and the daemon restarted. A certificate the validator
refused got a 401 with no audit row.

The agent listener already has both checks. `listen.mtls` names a CRL
(`crl_url`) and an emergency blocklist (`blocklist_path`), each with a refresh
interval. Three facts shape the admin side:

- Operator certificates can chain to their own CA bundle, not the agent one.
  The config reference example names `operator-ca.pem` apart from `agent-ca.pem`.
- A CRL applies only when a CA in the listener's bundle signed it
  (`CrlStore::trusting`, `src/mtls/crl.rs:95`).
- `listen.mtls` is optional and ignored when agents authenticate with bearer
  tokens, so admin HTTPS can't rely on its settings.

## Decision

**Admin HTTPS has its own revocation keys, named as on the agent listener.**
`listen.admin_https.mtls` accepts `crl_url`, `crl_refresh_interval_seconds`
(default 3600), `blocklist_path` and `blocklist_reload_interval_seconds`
(default 30) (`src/config.rs:410-426`, `:362-368`). Operators may point both
`blocklist_path` keys at one file. Entries are bare serials, so a shared file
applies each serial to certificates from both CAs.

**One helper builds the validator for both listeners.**
`build_mtls_validator` reads the listener's CA bundle, loads its revocation
sources and attaches them (`src/daemon.rs:1443-1467`). Admin HTTPS passes its
own sources and keeps its last good CRL in `admin-mtls-crl-cache.pem` beside the
database (`src/daemon.rs:626-633`). Its refresh task stops with the daemon.

**A CRL is trusted only when the operator CA bundle signed it.** The admin CRL
store trusts that bundle and nothing else (`src/mtls/revocation.rs:150-155`).
The fetch's TLS connection adds the operator CA bundle and
`tls.upstream_ca_bundle` as extra roots (`src/daemon.rs:1461-1462`).

**With a CRL configured, the listener fails closed until one is in force.**
Until a fetched or cached CRL applies, every operator certificate is refused.
One that passes the earlier checks gets reason `crl_unavailable`
(`src/mtls/validator.rs:204-207`). The admin UDS
doesn't use certificates, so it keeps working.

**Without a CRL configured, there is no CRL check.** The blocklist alone
applies when it is set. With neither key, the listener behaves as in 3.0.1:
chain plus `cert_identity`. No startup warning is added.

**Certificates the validator refuses are audited as `operator_auth_failure`.**
This covers a certificate that completes the TLS handshake and then fails
validation, such as a revoked one. The row carries
`auth_method: mtls`, `details.reason` and, for revocations, `details.serial_hex`
(`src/auth_v2/operator.rs:211-236`). The reason comes from `MtlsError::audit_reason`,
which the agent listener's `mtls_auth_failure` rows also use
(`src/mtls/validator.rs:48-75`). The row is written before the response. A
certificate the TLS handshake itself refuses, for example one from an unknown
CA, never reaches this check. It is logged at debug level only, as on the agent
listener (`src/agent_listener.rs:141-147`).

**A refused certificate is not retried with the bearer token.** The response is
the usual 401 `invalid_credential` (`src/admin/uds.rs:424-430`). Under `both`,
a client that presents a revoked certificate is refused even with a valid
bearer token. A client that presents no certificate still uses the bearer.

## Consequences

- An operator certificate can be refused within the blocklist reload interval,
  or at the next CRL refresh, without waiting for it to expire.
- An admin HTTPS listener with `crl_url` set accepts no operator certificate
  until some CRL has been applied. A client without a certificate under `both`,
  and the admin UDS, still get in.
- Once a CRL has been applied, it stays in force when later fetches fail, as on
  the agent listener. A certificate revoked during a CA outage is refused only
  after a fetch succeeds, or sooner through the blocklist.
- Existing configurations keep 3.0.1's accept and refuse decisions until an
  operator adds the keys. Only the new audit rows differ.
- Certificates the validator refuses now leave `operator_auth_failure` rows,
  beside the existing `unknown_cert_identity` ones. The event name is unchanged,
  so existing queries still match.

## Alternatives considered

- **Reuse `listen.mtls`'s CRL and blocklist.** Needs no schema change, but a
  CRL from the agent CA wouldn't apply to certificates from a separate operator
  CA. It also gives
  nothing when agents use bearer and `listen.mtls` is absent.
- **Fail open while no CRL is in force.** Keeps operators working during a CA
  outage, but admits a revoked operator for as long as the outage lasts.
- **Warn at startup when `mtls` or `both` has neither key.** Cheap, but adds a
  log contract the agent listener doesn't have. It was offered at sign-off and
  not chosen.
- **Fall back to the bearer token when the certificate is refused.** Would let
  the holder of a revoked certificate in with a token alone.
