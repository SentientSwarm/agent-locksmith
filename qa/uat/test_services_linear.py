"""The Linear service page, run as written (operator, agent).

Page: docs/services/linear.md. Linear is replaced by the local stub in
qa/fakes/linear_api.py, which serves GraphQL at `/graphql` (reached through
LINEAR_API_URL). The route key and an agent's own key are synthetic values
shaped unlike Linear's, written to the files the page reads.
"""

import json
import os
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from fakes import linear_api as ln
from harness.uat import daemon_ready

REPO = Path(__file__).resolve().parents[2]
GUIDE = REPO / "docs" / "guide"
PAGE = "docs/services/linear.md"
PORTS = ("LOCKSMITH_PORT",)

ROUTE = f"linear-{ln.URL_KEY}"
AGENTS_ROUTE = f"linear-agents-{ln.URL_KEY}"
OWN_KEY = "synthetic-linear-agent-key-sln-0002"
OWN_VIEWER = "Planner Bot"
VIEWER_QUERY = "{ viewer { name organization { urlKey } } }"


def case(n, kind="positive", covers=(), persona="OPR", codes=()):
    return pytest.mark.case(
        f"UAT-{persona}-SLN-CP{n}",
        area="UAT",
        kind=kind,
        covers=[f"services:linear#{c}" for c in covers],
        codes=list(codes),
    )


@pytest.fixture(scope="module")
def linear():
    stub = ln.LinearApi(viewers={OWN_KEY: OWN_VIEWER})
    try:
        yield stub
    finally:
        stub.close()


def operator_json(j, script):
    r = j.sh(script)
    assert r.code == 0, r.out
    return json.loads(r.out)


def write_secret(j, name, value):
    path = Path(j.var("LOCKSMITH_HOME"), name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(value + "\n")


def agent_call(j, token, route, path="/graphql", query=VIEWER_QUERY):
    """One GraphQL call as an agent: (status, JSON body)."""
    url = f"http://127.0.0.1:{j.var('LOCKSMITH_PORT')}/api/{route}{path}"
    req = urllib.request.Request(
        url,
        data=json.dumps({"query": query}).encode(),
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as res:
            return res.status, json.loads(res.read() or b"null")
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"null")


def keys(records):
    return {r.header("authorization") for r in records}


@case(
    1,
    covers=[
        "names",
        "route",
        "key",
        "policy",
        "agent",
        "agents-route",
        "own-agent",
        "rotate",
    ],
)
def test_operator_creates_the_route_and_stores_the_key(journey, linear):
    j = journey
    j.prereq(GUIDE / "01-install.md", "home", "operator", "config")
    j.prereq(GUIDE / "03-credential-custody.md", "sealing-key")
    j.secret_file("credential-sealing.key", "credential-sealing-key")
    j.env["LINEAR_API_URL"] = j.pins["LINEAR_API_URL"] = linear.url
    write_secret(j, "linear-key", ln.KEY)
    write_secret(j, "planner-bot-linear-key", OWN_KEY)
    j.secret_file("linear-key", "linear-synthetic-key")
    j.secret_file("planner-bot-linear-key", "linear-synthetic-agent-key")
    j.substitute(
        "Linear replaced by a local stub (qa/fakes/linear_api.py) through "
        "LINEAR_API_URL; the keys are synthetic values written to linear-key "
        "and planner-bot-linear-key"
    )
    j.start_from(
        GUIDE / "11-route-request-policy.md",
        "start",
        "daemon",
        ready=lambda: daemon_ready(j, "LOCKSMITH_PORT"),
    )

    j.run("names")
    assert j.var("LINEAR_ROUTE") == ROUTE
    j.run("route")
    out = j.run("key").out
    assert "cs_" in out and ln.KEY not in out, out
    j.run("policy")
    shown = operator_json(
        j, f"locksmith --format json tool request-policy {ROUTE} --show"
    )
    assert shown["request_policy"] == {
        "allow": [{"methods": ["POST"], "path": "/graphql"}],
        "deny": [],
    }, shown
    got = operator_json(j, f"locksmith --format json tool get {ROUTE}")
    assert got["metadata"]["service"] == "linear", got
    assert ln.KEY not in json.dumps(got)
    # Sealing the key reaches nothing: Locksmith doesn't check a Linear key.
    assert linear.count() == 0

    j.run("agent")
    token = j.var("TRIAGE_BOT_TOKEN")
    assert token.startswith("lk_")
    j.canaries.add(token, "agent-token")
    tools = json.loads(
        j.sh(
            f'curl -fsS -H "Authorization: Bearer {token}" '
            f'"http://127.0.0.1:$LOCKSMITH_PORT/tools"'
        ).out
    )["tools"]
    assert [(t["name"], t["service"], t["skill"]) for t in tools] == [
        (ROUTE, "linear", "/skill/locksmith-linear")
    ], tools
    # The route key reaches Linear bare, never the agent's bearer.
    status, doc = agent_call(j, token, ROUTE)
    assert status == 200 and doc["data"]["viewer"]["name"] == ln.VIEWER, doc
    assert keys(linear.records) == {ln.KEY}
    # The request policy holds the route to POST /graphql.
    before = linear.count()
    status, doc = agent_call(j, token, ROUTE, path="/api/graphql")
    assert status == 403 and doc["error"]["code"] == "request_not_allowed", doc
    assert linear.count() == before

    j.run("agents-route")
    j.run("own-agent")
    own = j.var("PLANNER_BOT_TOKEN")
    assert own.startswith("lk_")
    j.canaries.add(own, "own-agent-token")
    status, doc = agent_call(j, own, AGENTS_ROUTE)
    assert status == 200 and doc["data"]["viewer"]["name"] == OWN_VIEWER, doc
    assert linear.records[-1].header("authorization") == OWN_KEY
    # Each agent reaches only its own route.
    before = linear.count()
    status, doc = agent_call(j, own, ROUTE)
    assert status == 403 and doc["error"]["code"] == "tool_not_allowed", doc
    assert linear.count() == before

    out = j.run("rotate").out
    assert "cs_" in out and ln.KEY not in out, out
    status, doc = agent_call(j, token, ROUTE)
    assert status == 200 and linear.records[-1].header("authorization") == ln.KEY


@case(2, covers=["check"], persona="AGT")
def test_agent_sees_the_expected_workspace(journey, linear):
    before = linear.count()
    out = journey.run("check").out
    assert out.strip() == f"{ROUTE} reaches {ln.URL_KEY}", out
    hits = linear.records[before:]
    assert len(hits) == 1 and keys(hits) == {ln.KEY}
    assert hits[0].header("x-locksmith-agent") is None
    assert hits[0].json()["query"] == VIEWER_QUERY


@case(3, kind="refusal", covers=["agent"], persona="AGT", codes=["tool_not_allowed"])
def test_an_ungranted_agent_never_reaches_linear(journey, linear):
    j = journey
    reg = operator_json(
        j,
        f"locksmith --format json agent register --name other-bot "
        f"--allowlist {AGENTS_ROUTE}",
    )
    j.canaries.add(reg["token"], "ungranted-agent-token")
    before = linear.count()
    status, doc = agent_call(j, reg["token"], ROUTE)
    assert status == 403 and doc["error"]["code"] == "tool_not_allowed", doc
    assert linear.count() == before
    rows = operator_json(
        j,
        f"locksmith --format json audit query --agent {reg['public_id']} --tool {ROUTE}",
    )
    assert any(r["event"] == "authz_denied" for r in rows), rows
