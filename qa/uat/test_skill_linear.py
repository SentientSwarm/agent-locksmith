"""The Linear service skill's examples, run as written (agent).

Page: skills/locksmith-linear/SKILL.md. Linear is replaced by two local stubs
in qa/fakes/linear_api.py, one for each workspace, which serve GraphQL at
`/graphql`. The operator side (two routes, one for each workspace, an agent,
and a per-agent sealed key sent bare in `Authorization`) is set up here with
the CLI, as the Linear service page tells an operator to; the skill is what
the agent runs.

The keys are synthetic and shaped unlike Linear's.
"""

import json
from pathlib import Path

import pytest

from fakes import linear_api as ln
from harness.uat import daemon_ready

REPO = Path(__file__).resolve().parents[2]
GUIDE = REPO / "docs" / "guide"
PAGE = "skills/locksmith-linear/SKILL.md"
PORTS = ("LOCKSMITH_PORT",)

ROUTE = "linear-example"
OTHER_ROUTE = "linear-other"
OTHER_KEY = "synthetic-linear-route-key-0002"
OTHER_WORKSPACE = "other-workspace"


def case(n, kind="positive", covers=(), codes=()):
    return pytest.mark.case(
        f"UAT-AGT-SL-CP{n}",
        area="UAT",
        kind=kind,
        covers=[f"skill:locksmith-linear#{c}" for c in covers],
        codes=list(codes),
    )


@pytest.fixture(scope="module")
def linear():
    stub = ln.LinearApi()
    try:
        yield stub
    finally:
        stub.close()


@pytest.fixture(scope="module")
def other():
    stub = ln.LinearApi(key=OTHER_KEY, url_key=OTHER_WORKSPACE)
    try:
        yield stub
    finally:
        stub.close()


def operator(j, script):
    r = j.sh(script)
    assert r.code == 0, r.out
    return r.out


def bare(records, key=ln.KEY):
    return bool(records) and all(r.header("authorization") == key for r in records)


@case(1, covers=["helper", "find-route", "issue"])
def test_agent_finds_its_workspace_route_and_reads_an_issue(journey, linear, other):
    j = journey
    j.prereq(GUIDE / "01-install.md", "home", "operator", "config")
    j.prereq(GUIDE / "03-credential-custody.md", "sealing-key")
    j.secret_file("credential-sealing.key", "credential-sealing-key")
    j.canaries.add(ln.KEY, "linear-synthetic-key")
    j.canaries.add(OTHER_KEY, "linear-synthetic-key-2")
    j.start_from(
        GUIDE / "11-route-request-policy.md",
        "start",
        "daemon",
        ready=lambda: daemon_ready(j, "LOCKSMITH_PORT"),
    )
    for route, stub, workspace in (
        (ROUTE, linear, ln.URL_KEY),
        (OTHER_ROUTE, other, OTHER_WORKSPACE),
    ):
        operator(
            j,
            f"locksmith tool put {route} --upstream {stub.url} --auth none "
            f"--egress direct --metadata service=linear "
            f"--description 'Linear workspace {workspace}' > /dev/null",
        )
    home = Path(j.var("LOCKSMITH_HOME"))
    operator(
        j,
        f"""
        locksmith --format json agent register --name triage-bot \
          --allowlist {ROUTE},{OTHER_ROUTE} > "$LOCKSMITH_HOME/triage-bot.json"
    """,
    )
    agent = json.loads((home / "triage-bot.json").read_text())
    for route, key in ((ROUTE, ln.KEY), (OTHER_ROUTE, OTHER_KEY)):
        path = home / f"{route}.key"
        path.write_text(key)
        path.chmod(0o600)
        operator(
            j,
            f"locksmith agent set-credential {agent['public_id']} {route} "
            f'--stored-header-stdin --header Authorization < "{path}" > /dev/null',
        )
        path.unlink()
    j.env |= {
        "LOCKSMITH_URL": f"http://127.0.0.1:{j.var('LOCKSMITH_PORT')}",
        "LOCKSMITH_TOKEN": agent["token"],
        "LINEAR_ROUTE": ROUTE,
    }
    j.canaries.add(agent["token"], "agent-token")
    j.substitute(
        "Linear replaced by two local stubs (qa/fakes/linear_api.py), one for each "
        "workspace, behind routes the run creates; the keys are synthetic"
    )

    out = j.run("helper").out
    assert out.strip() == "", out
    out = j.run("find-route").out
    lines = sorted(out.strip().splitlines())
    assert lines == [
        f"{ROUTE}\t{ln.URL_KEY}\t{ln.VIEWER}",
        f"{OTHER_ROUTE}\t{OTHER_WORKSPACE}\t{ln.VIEWER}",
    ], out
    # Each workspace's key went to its own workspace, bare, never the agent's bearer.
    assert bare(linear.records_for("viewer")), (
        "viewer reached the stub without the bare key"
    )
    assert bare(other.records_for("viewer"), OTHER_KEY)
    for r in linear.records + other.records:
        assert agent["token"] not in (r.header("authorization") or "")

    out = j.run("issue").out
    assert out.strip() == f"{ln.ISSUE} In Progress: {ln.ISSUE_TITLE}", out
    assert j.var("LINEAR_ISSUE_ID") == ln.ISSUE_ID
    (hit,) = linear.records_for("issue")
    assert hit.json()["variables"] == {"id": ln.ISSUE} and bare([hit])


@case(2, kind="corner", covers=["errors"])
def test_a_200_with_errors_is_reported_as_a_failure(journey, linear):
    before = len(linear.records_for("issue"))
    r = journey.run("errors", expect=1)
    assert "Linear call failed: HTTP 200" in r.out, r.out
    assert "linear INVALID_INPUT: Entity not found: Issue" in r.out, r.out
    hits = linear.records_for("issue")[before:]
    assert len(hits) == 1 and hits[0].json()["variables"] == {"id": ln.MISSING}
    # The stub really answered 200 with an errors array (not a 4xx).
    status, doc = linear.respond(
        "POST", "/graphql", {"authorization": [ln.KEY]}, hits[0].body
    )
    assert status == 200 and doc["errors"], doc
    # The helper also fails on Linear's 400 (a malformed query) ...
    r = journey.sh("./linear-gql '{ issue(id: \"EX-1\") { title }'")
    assert r.code == 1 and "Linear call failed: HTTP 400" in r.out, r.out
    assert "linear GRAPHQL_PARSE_FAILED:" in r.out, r.out
    # ... and the stub refuses a key that isn't sent bare.
    status, doc = linear.respond(
        "POST", "/graphql", {"authorization": [f"Bearer {ln.KEY}"]}, hits[0].body
    )
    assert status == 401 and doc["errors"], doc


@case(3, covers=["check-workspace", "comment", "check-comment"])
def test_agent_checks_the_workspace_and_comments_once(journey, linear, other):
    out = journey.run("check-workspace").out
    assert out.strip() == f"route {ROUTE} reaches {ln.URL_KEY}", out
    out = journey.run("comment").out
    assert out.startswith(
        f"commented https://linear.app/{ln.URL_KEY}/issue/{ln.ISSUE}#comment-"
    ), out
    (hit,) = linear.records_for("commentCreate")
    assert hit.json()["variables"] == {
        "input": {"issueId": ln.ISSUE_ID, "body": journey.var("LINEAR_COMMENT")}
    } and bare([hit])
    assert linear.comments[-1]["body"] == journey.var("LINEAR_COMMENT")
    assert other.records_for("commentCreate") == []
    out = journey.run("check-comment").out
    assert out.strip() == "already commented", out
    # The read did not repeat the mutation.
    assert len(linear.records_for("commentCreate")) == 1
