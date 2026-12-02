"""Revocation of operator certificates on admin HTTPS (listen.admin_https.mtls).

Docs: docs/reference/config.md#listenadmin_https (blocklist_path and crl_url under
listen.admin_https.mtls mirror listen.mtls) and
docs/operator/runbooks/mtls-revocation.md#1-emergency-revoke-immediately (the revoke
procedure). The blocklist cases run in order against one daemon whose admin HTTPS
listener runs in mtls mode with an emergency blocklist; the CRL cases run in order
against a second daemon whose admin HTTPS listener fetches its CRL from fakes.tls_crl.
"""

import pytest

from fakes.pki import CA
from fakes.tls_crl import CrlServer
from fakes.tls_pki import client_context, https, now_ms, serial_hex, server_files, wait_for
from harness.target import free_port

case = pytest.mark.case
LIST = "admin.GET./admin/operator/agents"
REVOCATION = "beh.admin-https.revocation"
OPERATOR_ID = "qa-operator@example.test"
RELOAD_S = 1


@pytest.fixture(scope="module")
def adm(target_factory):
    ca = CA.create("qa-tls-admin-rev-ca")
    port = free_port()
    files = {}

    def overlay(work):
        files.update(server_files(work, ca, ca.server(), "admin-rev"))
        files["blocklist"] = str(work / "tls" / "admin-blocklist")
        (work / "tls" / "admin-blocklist").write_text("# qa operator blocklist\n")
        # docs/operator/runbooks/mtls-onboarding.md#5-onboard-the-operator-t67
        ops = work / "operators.yaml"
        ops.write_text(ops.read_text().rstrip("\n") + f'\n    cert_identity: "{OPERATOR_ID}"\n')
        return {
            "listen": {
                "admin_https": {
                    "enabled": True,
                    "host": "127.0.0.1",
                    "port": port,
                    "auth_mode": "mtls",
                    "cert_path": files["cert"],
                    "key_path": files["key"],
                    "mtls": {
                        "ca_bundle_path": files["ca"],
                        "blocklist_path": files["blocklist"],
                        "blocklist_reload_interval_seconds": RELOAD_S,
                    },
                }
            }
        }

    target = target_factory(config=overlay, label="tls-admin-revocation")
    # Two operator certificates for the same operator, from the same CA.
    return {
        "t": target,
        "port": port,
        "files": files,
        "a": ca.client(OPERATOR_ID),
        "b": ca.client(OPERATOR_ID),
    }


def call(adm, key):
    t = adm["t"]
    ctx = client_context(t, adm["files"]["ca"], adm[key], f"admin-rev-{key}")
    response, refused = https(t, "GET", "/admin/operator/agents", adm["port"], ctx)
    assert refused is None, refused
    return response


def ok(adm, key):
    return call(adm, key).status == 200


def operator_failures(target, since_ms, reason):
    """operator_auth_failure rows (auth_method mtls) with details.reason, via `locksmith audit`.
    docs/operator/runbooks/mtls-revocation.md#3-verify-the-revoke-landed."""
    rows = target.cli(
        "audit", "query", "--event-class", "security", "--since-ms", str(since_ms), "--limit", "200"
    )
    assert rows.code == 0, rows.err
    return [
        r
        for r in (rows.json or [])
        if r.get("event") == "operator_auth_failure"
        and r.get("auth_method") == "mtls"
        and (r.get("details") or {}).get("reason") == reason
    ]


def assert_failure_row(target, since_ms, reason, serial):
    """A denied operator_auth_failure row names the reason, with serial_hex or null."""
    rows = wait_for(lambda: operator_failures(target, since_ms, reason), 5)
    assert rows, f"no operator_auth_failure reason={reason} audit row"
    row = rows[-1]
    assert row.get("decision") == "denied"
    assert row["details"].get("serial_hex") == serial


@case("SMK-TLS-052", area="TLS", kind="positive", covers=[REVOCATION, LIST])
def test_operator_certificate_with_a_blocklist_configured(adm):
    """docs/reference/config.md#listenadmin_https: with blocklist_path set and the serial
    not listed, an operator certificate authenticates on admin HTTPS."""
    assert ok(adm, "a")
    assert ok(adm, "b")


@case(
    "SMK-TLS-053",
    area="TLS",
    kind="refusal",
    covers=[REVOCATION, LIST, "cli.mtls.revoke"],
    codes=["invalid_credential"],
)
def test_revoked_operator_certificate_is_refused(adm):
    """docs/operator/runbooks/mtls-revocation.md#1-emergency-revoke-immediately, applied to
    listen.admin_https.mtls.blocklist_path: `locksmith mtls revoke` adds the serial, and
    within the reload interval the certificate gets 401 invalid_credential, with an
    operator_auth_failure row naming revoked_by_blocklist and the serial. Another
    certificate from the same CA keeps working."""
    t = adm["t"]
    since = now_ms()
    revoke = t.cli(
        "mtls",
        "revoke",
        serial_hex(adm["a"]),
        "--blocklist-path",
        adm["files"]["blocklist"],
        "--reason",
        "qa drill: operator certificate",
        socket_flag=False,
    )
    assert revoke.code == 0, revoke.err
    assert wait_for(lambda: not ok(adm, "a"), RELOAD_S + 5), (
        "revoked operator certificate still authenticates"
    )
    response = call(adm, "a")
    assert response.status == 401
    assert response.code == "invalid_credential"
    assert_failure_row(t, since, "revoked_by_blocklist", serial_hex(adm["a"]))
    assert ok(adm, "b"), "an unrevoked operator certificate was refused"


@case("SMK-TLS-054", area="TLS", kind="positive", covers=[REVOCATION, LIST])
def test_blocklist_removal_restores_operator_access(adm):
    """docs/operator/runbooks/mtls-revocation.md#7-tabletop-drill (step 4): removing the
    serial from the admin HTTPS blocklist restores access within the reload interval."""
    adm["t"].write_file("tls/admin-blocklist", "# qa drill complete\n")
    assert wait_for(lambda: ok(adm, "a"), RELOAD_S + 5), (
        "operator access not restored after blocklist removal"
    )


# ---- CRL (listen.admin_https.mtls.crl_url) ----


@pytest.fixture(scope="module")
def admin_crl():
    server = CrlServer()
    yield server
    server.close()


@pytest.fixture(scope="module")
def admc(target_factory, admin_crl):
    ca = CA.create("qa-tls-admin-crl-ca")
    port = free_port()
    files = {}

    def overlay(work):
        files.update(server_files(work, ca, ca.server(), "admin-crl"))
        ops = work / "operators.yaml"
        ops.write_text(ops.read_text().rstrip("\n") + f'\n    cert_identity: "{OPERATOR_ID}"\n')
        return {
            "listen": {
                "admin_https": {
                    "enabled": True,
                    "host": "127.0.0.1",
                    "port": port,
                    "auth_mode": "mtls",
                    "cert_path": files["cert"],
                    "key_path": files["key"],
                    "mtls": {
                        "ca_bundle_path": files["ca"],
                        "crl_url": admin_crl.url,
                        "crl_refresh_interval_seconds": RELOAD_S,
                    },
                }
            }
        }

    target = target_factory(config=overlay, label="tls-admin-crl")
    return {
        "t": target,
        "ca": ca,
        "port": port,
        "files": files,
        "a": ca.client(OPERATOR_ID),
        "b": ca.client(OPERATOR_ID),
    }


@case(
    "SMK-TLS-055",
    area="TLS",
    kind="refusal",
    covers=[REVOCATION, LIST],
    codes=["invalid_credential"],
)
def test_no_crl_in_force_refuses_operator_certificates(admc, admin_crl):
    """docs/operator/runbooks/mtls-revocation.md#2-standard-crl-revocation, applied to
    listen.admin_https.mtls.crl_url: with neither a fetched nor a cached CRL, revocation
    cannot be checked, so every operator certificate gets 401 invalid_credential and an
    operator_auth_failure row naming crl_unavailable (no serial)."""
    assert admin_crl.fetches >= 1, "the daemon never fetched crl_url before serving"
    since = now_ms()
    for key in ("a", "b"):
        response = call(admc, key)
        assert response.status == 401
        assert response.code == "invalid_credential"
    assert_failure_row(admc["t"], since, "crl_unavailable", None)


@case("SMK-TLS-056", area="TLS", kind="positive", covers=[REVOCATION, LIST])
def test_trusted_crl_restores_operator_access(admc, admin_crl):
    """docs/operator/runbooks/mtls-revocation.md#2-standard-crl-revocation ("until a CRL is
    applied"): a CRL signed by the operator CA is applied on the next refresh, operator
    certificates authenticate, and the last good CRL is kept in admin-mtls-crl-cache.pem
    beside the database."""
    admin_crl.serve(admc["ca"].crl())
    assert wait_for(lambda: ok(admc, "a"), 10), (
        "operator certificate still refused after a valid CRL was served"
    )
    cache = admc["t"].work / "admin-mtls-crl-cache.pem"
    assert wait_for(cache.exists, 5), "last good CRL not written to the cache"


@case(
    "SMK-TLS-057",
    area="TLS",
    kind="refusal",
    covers=[REVOCATION, LIST],
    codes=["invalid_credential"],
)
def test_crl_revoked_operator_certificate_is_refused(admc, admin_crl):
    """docs/operator/runbooks/mtls-revocation.md#2-standard-crl-revocation, applied to
    listen.admin_https.mtls.crl_url: a serial on the operator CA's CRL is refused within
    the refresh interval with 401 invalid_credential and an operator_auth_failure audit row
    naming revoked_by_crl and the serial; another certificate from the same CA
    keeps working."""
    since = now_ms()
    admin_crl.serve(admc["ca"].crl(revoked=(admc["b"].serial,)))
    assert wait_for(lambda: not ok(admc, "b"), RELOAD_S + 5), (
        "CRL-revoked operator certificate still authenticates"
    )
    response = call(admc, "b")
    assert response.status == 401
    assert response.code == "invalid_credential"
    assert_failure_row(admc["t"], since, "revoked_by_crl", serial_hex(admc["b"]))
    assert ok(admc, "a"), "an unrevoked operator certificate was refused"
