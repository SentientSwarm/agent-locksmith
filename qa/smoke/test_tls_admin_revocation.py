"""Revocation of operator certificates on admin HTTPS (listen.admin_https.mtls).

Docs: docs/reference/config.md#listenadmin_https (blocklist_path and crl_url under
listen.admin_https.mtls mirror listen.mtls) and
docs/operator/runbooks/mtls-revocation.md#1-emergency-revoke-immediately (the revoke
procedure). The cases run in order against one daemon whose admin HTTPS listener
runs in mtls mode with an emergency blocklist.
"""

import pytest

from fakes.pki import CA
from fakes.tls_pki import client_context, https, serial_hex, server_files, wait_for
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
    within the reload interval the certificate gets 401 invalid_credential. Another
    certificate from the same CA keeps working."""
    t = adm["t"]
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
    assert ok(adm, "b"), "an unrevoked operator certificate was refused"


@case("SMK-TLS-054", area="TLS", kind="positive", covers=[REVOCATION, LIST])
def test_blocklist_removal_restores_operator_access(adm):
    """docs/operator/runbooks/mtls-revocation.md#7-tabletop-drill (step 4): removing the
    serial from the admin HTTPS blocklist restores access within the reload interval."""
    adm["t"].write_file("tls/admin-blocklist", "# qa drill complete\n")
    assert wait_for(lambda: ok(adm, "a"), RELOAD_S + 5), (
        "operator access not restored after blocklist removal"
    )
