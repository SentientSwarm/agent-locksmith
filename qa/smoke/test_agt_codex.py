"""Codex wire fixups (CLAUDE.md Phase G2-G5, docs/concepts/oauth-flow.md#per-request-hot-path)
and the OAuth proxy refusals, against a fake upstream whose path contains
/backend-api/codex and a fake token endpoint."""

import json
import shutil
import socket
import tempfile
import time
from pathlib import Path

import pytest

from fakes.agt_support import (
    ACCOUNT_ID,
    CRED,
    TokenEndpoint,
    access_jwt,
    audit,
    codex_seed,
    enrol,
    put_tool,
    sealing_key,
    write_seed,
)
from fakes.agt_upstream import Upstream

case = pytest.mark.case
API = "agent.ANY./api/{tool_name}/{*path}"
FIX = "beh.codex.fixups"
FLOW = "docs/concepts/oauth-flow.md"
DEFAULT_INSTRUCTIONS = "You are a helpful assistant."
MIB = 1024 * 1024
LIMIT = 10 * MIB  # agt-codexl body_limit_bytes


@pytest.fixture(scope="module")
def cx(target_factory):
    up = Upstream()
    tokens = TokenEndpoint()
    up.routes["/oauth/token"] = tokens
    seed_dir = Path(tempfile.mkdtemp(prefix="agt-seed-"))
    seed = write_seed(seed_dir, [codex_seed(up)])
    env = {
        "AGT_CRED_TOKEN": CRED,
        "LOCKSMITH_OAUTH_SEALING_KEY": sealing_key(),
        "LOCKSMITH_SEED_PATH": str(seed),
    }
    t = target_factory(label="agt-codex", upstream=False, env=env)
    jwt = access_jwt()
    t.canaries.add(jwt, "agt-codex-access-token")
    tokens.plans["agt-rt-default-0001"] = (jwt, "agt-rt-default-0001", 3600)
    tokens.plans["agt-rt-acct-0001"] = (jwt, "agt-rt-acct-0001", 3600)
    flaky = access_jwt(label="flaky")
    t.canaries.add(flaky, "agt-codex-flaky-access-token")
    # Short-lived first grant; its rotated refresh token is unknown to the
    # fake provider, so every later refresh fails with a provider 500.
    tokens.plans["agt-rt-flaky-0001"] = (flaky, "agt-rt-flaky-0002", 30)
    put_tool(
        t,
        "agt-codexb",
        f"{up.url}/backend-api/codex",
        "bearer=AGT_CRED_TOKEN",
        "--egress",
        "direct",
    )
    # Upstream path does not match the Codex inference rule; the explicit
    # profile alone turns the Codex behaviours on (brokered routes phase 1).
    put_tool(
        t,
        "agt-codexp",
        f"{up.url}/plain",
        "bearer=AGT_CRED_TOKEN",
        "--egress",
        "direct",
        "--profile",
        "openai-codex-responses",
    )
    # AGENT-248: a Codex route with an explicit 10 MiB body limit; the
    # fixup is bounded by this limit and nothing smaller.
    put_tool(
        t,
        "agt-codexl",
        f"{up.url}/large/backend-api/codex",
        "bearer=AGT_CRED_TOKEN",
        "--egress",
        "direct",
        "--body-limit",
        str(LIMIT),
    )
    agent = enrol(
        t,
        "qa-agt-codex",
        ["agt-codexb", "agt-codexp", "agt-codexl"],
        {
            "agt-codexb": ["--auth", "bearer=AGT_CRED_TOKEN"],
            "agt-codexp": ["--auth", "bearer=AGT_CRED_TOKEN"],
            "agt-codexl": ["--auth", "bearer=AGT_CRED_TOKEN"],
        },
    )
    yield {"t": t, "up": up, "tokens": tokens, "agent": agent, "jwt": jwt}
    up.close()
    shutil.rmtree(seed_dir, ignore_errors=True)


def bootstrap(t, label: str, refresh_token: str):
    return t.cli(
        "oauth",
        "bootstrap",
        "codex",
        "--label",
        label,
        "--refresh-token-stdin",
        stdin=refresh_token + "\n",
    )


@case("SMK-AGT-030", area="AGT", kind="positive", covers=[API, FIX])
def test_codex_responses_body_and_headers_fixed_up(cx):
    """docs/concepts/oauth-flow.md#how-it-works (G3 store:false, stream:true, default instructions), CLAUDE.md G5
    (max_output_tokens removed), docs/concepts/oauth-flow.md#required-header-injection-phase-g4 (G4 OpenAI-Beta forced, originator =
    agent name), docs/concepts/oauth-flow.md#audit audit details.codex_body_fixup."""
    t, up, agent = cx["t"], cx["up"], cx["agent"]
    body = {
        "model": "qa-model",
        "input": [],
        "store": True,
        "stream": False,
        "max_output_tokens": 9,
    }
    resp = t.http(
        "POST",
        "/api/agt-codexb/responses",
        token=agent["token"],
        body=body,
        headers={"OpenAI-Beta": "agent-chosen-value"},
    )
    assert resp.status == 200
    rec = up.last("/backend-api/codex/responses")
    sent = rec.json()
    assert sent["store"] is False
    assert sent["stream"] is True
    assert sent["instructions"] == DEFAULT_INSTRUCTIONS
    assert "max_output_tokens" not in sent
    assert sent["model"] == "qa-model"
    assert rec.headers.get("openai-beta") == ["responses=experimental"]
    assert rec.header("originator") == agent["name"]
    assert rec.headers.get("authorization") == [f"Bearer {CRED}"]
    fixup = audit(t, "agt-codexb", "proxy_request")[0]["details"]["codex_body_fixup"]
    assert set(fixup["fields_overridden"]) == {"store", "stream"}
    assert "instructions" in fixup["fields_added"]


@case(
    "SMK-AGT-065",
    area="AGT",
    kind="positive",
    covers=[API, FIX, "beh.route.profile"],
)
def test_explicit_codex_profile_applies_fixups_off_codex_path(cx):
    """cli-reference.md "Route profiles": `--profile openai-codex-responses` applies the Codex
    body fixups (G3/G5) and required headers (G4) on an upstream whose path does not contain
    /backend-api/codex, as a broker URL would not."""
    t, up, agent = cx["t"], cx["up"], cx["agent"]
    body = {"model": "qa-model", "input": [], "store": True, "max_output_tokens": 9}
    resp = t.http(
        "POST", "/api/agt-codexp/responses", token=agent["token"], body=body
    )
    assert resp.status == 200
    rec = up.last("/plain/responses")
    sent = rec.json()
    assert sent["store"] is False
    assert sent["stream"] is True
    assert sent["instructions"] == DEFAULT_INSTRUCTIONS
    assert "max_output_tokens" not in sent
    assert rec.headers.get("openai-beta") == ["responses=experimental"]
    assert rec.header("originator") == agent["name"]
    assert rec.headers.get("authorization") == [f"Bearer {CRED}"]


@case("SMK-AGT-031", area="AGT", kind="corner", covers=[API, FIX])
def test_codex_preserves_agent_instructions_and_originator(cx):
    """docs/concepts/oauth-flow.md#how-it-works instructions preserved if set; docs/concepts/oauth-flow.md#required-header-injection-phase-g4 agent-supplied originator
    preserved; docs/concepts/oauth-flow.md#size-cap codex_body_fixup omitted when the body was already correct."""
    t, up, agent = cx["t"], cx["up"], cx["agent"]
    body = {
        "model": "qa-model",
        "input": [],
        "store": False,
        "stream": True,
        "instructions": "be terse",
    }
    resp = t.http(
        "POST",
        "/api/agt-codexb/responses",
        token=agent["token"],
        body=body,
        headers={"originator": "codex_cli_rs"},
    )
    assert resp.status == 200
    rec = up.last("/backend-api/codex/responses")
    assert rec.json() == body
    assert rec.header("originator") == "codex_cli_rs"
    assert rec.headers.get("openai-beta") == ["responses=experimental"]
    assert (
        "codex_body_fixup" not in audit(t, "agt-codexb", "proxy_request")[0]["details"]
    )


@case("SMK-AGT-032", area="AGT", kind="corner", covers=[API, FIX])
def test_codex_non_responses_path_keeps_body_gets_headers(cx):
    """docs/concepts/oauth-flow.md#how-it-works other codex endpoints pass through untouched; docs/concepts/oauth-flow.md#wire-framing--content-length--transfer-encoding-stripped the G4
    headers apply to every /backend-api/codex/* request."""
    t, up, agent = cx["t"], cx["up"], cx["agent"]
    body = {"store": True, "max_output_tokens": 3}
    resp = t.http("POST", "/api/agt-codexb/sessions", token=agent["token"], body=body)
    assert resp.status == 200
    rec = up.last("/backend-api/codex/sessions")
    assert rec.json() == body
    assert rec.headers.get("openai-beta") == ["responses=experimental"]
    assert rec.header("originator") == agent["name"]


@case(
    "SMK-AGT-033",
    area="AGT",
    kind="refusal",
    covers=[API, FIX],
    codes=["codex_body_too_large"],
)
def test_codex_body_over_route_limit_is_413(cx):
    """docs/concepts/oauth-flow.md#size-cap — a /responses body over the route's body_limit_bytes
    is 413 with code codex_body_too_large; nothing is dispatched (AGENT-248)."""
    t, up, agent = cx["t"], cx["up"], cx["agent"]
    before = up.count("/large")
    big = json.dumps({"model": "qa-model", "input": "x" * (LIMIT + 16)})
    resp = t.http(
        "POST",
        "/api/agt-codexl/responses",
        token=agent["token"],
        body=big,
        headers={"Content-Type": "application/json"},
    )
    assert resp.status == 413
    assert resp.code == "codex_body_too_large"
    assert resp.json["error"]["type"] == "payload_too_large"
    assert str(LIMIT) in resp.json["error"]["message"]
    assert up.count("/large") == before, "a refused request reached the upstream"


@case("SMK-AGT-093", area="AGT", kind="positive", covers=[API, FIX])
def test_codex_body_over_one_mib_is_fixed_up(cx):
    """docs/concepts/oauth-flow.md#size-cap — a 3 MiB /responses body under the route's limit
    reaches the upstream with the G3 fixups (store:false, stream:true, default instructions) and
    G5 (max_output_tokens removed); the old 1 MiB cap is gone (AGENT-248)."""
    t, up, agent = cx["t"], cx["up"], cx["agent"]
    payload = "y" * (3 * MIB)
    body = {"model": "qa-model", "input": payload, "max_output_tokens": 7}
    resp = t.http("POST", "/api/agt-codexl/responses", token=agent["token"], body=body)
    assert resp.status == 200, resp.text[:500]
    rec = up.last("/large/backend-api/codex/responses")
    sent = rec.json()
    assert sent["store"] is False
    assert sent["stream"] is True
    assert sent["instructions"] == DEFAULT_INSTRUCTIONS
    assert "max_output_tokens" not in sent
    assert sent["input"] == payload
    rows = audit(t, "agt-codexl", "proxy_request", limit=5)
    assert rows, "no proxy_request audit row"
    fixup = rows[0]["details"]["codex_body_fixup"]
    assert fixup["fields_added"] == ["store", "stream", "instructions"]
    assert fixup["fields_removed"] == ["max_output_tokens"]


@case("SMK-AGT-094", area="AGT", kind="corner", covers=[API, FIX])
def test_codex_non_json_body_over_one_mib_passes_through(cx):
    """docs/concepts/oauth-flow.md#how-it-works — a non-JSON /responses body over 1 MiB passes
    through byte for byte (codex is the right party to reject it) (AGENT-248)."""
    t, up, agent = cx["t"], cx["up"], cx["agent"]
    body = b"not json " + b"z" * (2 * MIB)
    resp = t.http(
        "POST",
        "/api/agt-codexl/responses",
        token=agent["token"],
        body=body,
        headers={"Content-Type": "text/plain"},
    )
    assert resp.status == 200, resp.text[:500]
    rec = up.last("/large/backend-api/codex/responses")
    assert rec.body == body


@case("SMK-AGT-095", area="AGT", kind="corner", covers=[API, FIX])
def test_codex_upload_abandoned_mid_body_is_not_forwarded(cx):
    """docs/concepts/oauth-flow.md#size-cap — an agent that disconnects part way through a large
    /responses upload gets nothing forwarded: no upstream request, no partial body; the
    request is audited as request_body_read_error (AGENT-248)."""
    t, up, agent = cx["t"], cx["up"], cx["agent"]
    before = up.count("/large")
    declared = 3 * MIB
    head = (
        "POST /api/agt-codexl/responses HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{t.port}\r\n"
        f"Authorization: Bearer {agent['token']}\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {declared}\r\n"
        "\r\n"
    ).encode()
    partial = b'{"model":"qa-model","input":"' + b"w" * MIB
    with socket.create_connection(("127.0.0.1", t.port), timeout=10) as sock:
        sock.sendall(head + partial)
        time.sleep(0.5)
    t.bundle.transcript(
        t.current_case,
        "http",
        f"POST /api/agt-codexl/responses (bearer), Content-Length {declared}, "
        f"{len(partial)} bytes sent, then the connection closed",
    )
    deadline = time.monotonic() + 10
    rows = []
    while time.monotonic() < deadline:
        rows = audit(t, "agt-codexl", "request_body_read_error", limit=10)
        if rows:
            break
        time.sleep(0.2)
    assert rows, "the abandoned upload was not audited"
    assert rows[0]["status"] == 400
    assert up.count("/large") == before, "an abandoned upload reached the upstream"


@case(
    "SMK-AGT-034",
    area="AGT",
    kind="positive",
    covers=[API, FIX, "cli.oauth.bootstrap", "cli.agent.set-credential"],
)
def test_codex_oauth_injects_token_and_account_header(cx):
    """docs/concepts/oauth-flow.md#codex-openai-chatgpt-subscription bootstrap + explicit label selection; docs/concepts/oauth-flow.md#per-request-hot-path and docs/concepts/oauth-flow.md#the-codex-special-case-phase-g2 G2
    `ChatGPT-Account-ID` from the access-token JWT claim; docs/concepts/oauth-flow.md#per-request-hot-path agent auth stripped and
    `Authorization: Bearer <access_token>` injected; docs/concepts/oauth-flow.md#audit-fields audit fields."""
    t, up, tokens = cx["t"], cx["up"], cx["tokens"]
    boot = bootstrap(t, "default", "agt-rt-default-0001")
    assert boot.code == 0, boot.err
    assert "agt-rt-default-0001" in tokens.calls
    agent = enrol(
        t, "qa-agt-codex-oauth", ["codex"], {"codex": ["--oauth-session", "default"]}
    )
    resp = t.http(
        "POST",
        "/api/codex/responses",
        token=agent["token"],
        body={"model": "qa-model", "input": []},
    )
    assert resp.status == 200
    rec = up.last("/backend-api/codex/responses")
    assert rec.headers.get("authorization") == [f"Bearer {cx['jwt']}"]
    assert rec.header("chatgpt-account-id") == ACCOUNT_ID
    assert rec.headers.get("openai-beta") == ["responses=experimental"]
    assert rec.header("originator") == agent["name"]
    row = audit(t, "codex", "proxy_request")[0]
    assert row["details"]["auth_mode"] == "oauth_device_code"
    assert row["details"]["oauth_session_label"] == "default"
    assert row["details"]["auth_source"] == "agent_override"


@case(
    "SMK-AGT-037",
    area="AGT",
    kind="positive",
    covers=[API, FIX, "cli.oauth.bootstrap", "cli.agent.set-credential"],
)
def test_codex_account_header_is_only_the_sessions(cx):
    """docs/concepts/oauth-flow.md#the-codex-special-case-phase-g2 G2: Locksmith owns `ChatGPT-Account-ID`
    on codex routes, so an agent-sent value never reaches the upstream and the upstream
    receives exactly one, the selected session's."""
    t, up = cx["t"], cx["up"]
    boot = bootstrap(t, "acct", "agt-rt-acct-0001")
    assert boot.code == 0, boot.err
    agent = enrol(
        t, "qa-agt-codex-acct", ["codex"], {"codex": ["--oauth-session", "acct"]}
    )
    resp = t.http(
        "POST",
        "/api/codex/responses",
        token=agent["token"],
        headers={"ChatGPT-Account-ID": "acct-agent-chosen"},
        body={"model": "qa-model", "input": []},
    )
    assert resp.status == 200
    rec = up.last("/backend-api/codex/responses")
    assert rec.headers.get("chatgpt-account-id") == [ACCOUNT_ID]


@case(
    "SMK-AGT-035",
    area="AGT",
    kind="refusal",
    covers=[API],
    codes=["oauth_session_missing"],
)
def test_selected_oauth_label_without_session_is_503(cx):
    """docs/concepts/oauth-flow.md#per-request-hot-path + docs/reference/wire-contract.md#error-envelope — the selected label has no bootstrapped
    session: 503 oauth_session_missing, no upstream dispatch, no other label used."""
    t, up = cx["t"], cx["up"]
    agent = enrol(
        t, "qa-agt-codex-ghost", ["codex"], {"codex": ["--oauth-session", "ghost"]}
    )
    before = up.count("/backend-api")
    resp = t.http(
        "POST", "/api/codex/responses", token=agent["token"], body={"input": []}
    )
    assert resp.status == 503
    assert resp.code == "oauth_session_missing"
    assert up.count("/backend-api") == before, "a refused request reached the upstream"


@case(
    "SMK-AGT-036",
    area="AGT",
    kind="refusal",
    covers=[API],
    codes=["oauth_refresh_failed"],
)
def test_failed_refresh_is_503_oauth_refresh_failed(cx):
    """docs/concepts/oauth-flow.md#per-request-hot-path + docs/reference/wire-contract.md#error-envelope — an expiring access token is refreshed
    inline; when the provider refresh fails the session is degraded and the call is 503
    oauth_refresh_failed with no upstream dispatch."""
    t, up = cx["t"], cx["up"]
    boot = bootstrap(t, "flaky", "agt-rt-flaky-0001")
    assert boot.code == 0, boot.err
    agent = enrol(
        t, "qa-agt-codex-flaky", ["codex"], {"codex": ["--oauth-session", "flaky"]}
    )
    before = up.count("/backend-api")
    resp = t.http(
        "POST", "/api/codex/responses", token=agent["token"], body={"input": []}
    )
    assert resp.status == 503
    assert resp.code == "oauth_refresh_failed"
    assert up.count("/backend-api") == before, "a refused request reached the upstream"
