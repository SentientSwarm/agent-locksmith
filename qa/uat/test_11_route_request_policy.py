"""Journey 11: restrict a route with a request policy (operator, agent).

Guide: docs/guide/11-route-request-policy.md. GitHub is replaced by the local
checks stub in qa/fakes/github_checks.py, reached through GITHUB_API_URL, and
the classic token by a synthetic value written to the file the page reads.
"""

import json
import os
from pathlib import Path

import pytest

from fakes import github_checks as gh
from harness.uat import daemon_ready

GUIDE = Path(__file__).resolve().parents[2] / "docs" / "guide"
PAGE = "11-route-request-policy.md"
PORTS = ("LOCKSMITH_PORT",)

# Synthetic, and shaped unlike a real GitHub token so secret scanners stay quiet.
TOKEN = "synthetic-classic-checks-token-uat11-0001"
ROUTE = f"github-checks-{gh.OWNER}"
C16 = [
    f"/repos/{gh.OWNER}/*/commits/*/check-runs",
    f"/repos/{gh.OWNER}/*/commits/*/check-suites",
    f"/repos/{gh.OWNER}/*/check-runs/*",
    f"/repos/{gh.OWNER}/*/check-runs/*/annotations",
    f"/repos/{gh.OWNER}/*/check-suites/*",
    f"/repos/{gh.OWNER}/*/check-suites/*/check-runs",
]
POLICY = {"allow": [{"methods": ["GET", "HEAD"], "path": p} for p in C16], "deny": []}


def case(n, kind="positive", covers=(), persona="OPR", codes=()):
    return pytest.mark.case(
        f"UAT-{persona}-11-CP{n}",
        area="UAT",
        kind=kind,
        covers=[f"guide:11-route-request-policy#{c}" for c in covers],
        codes=list(codes),
    )


@pytest.fixture(scope="module")
def stub():
    s = gh.GithubChecks()
    try:
        yield s
    finally:
        s.close()


def write_token(j):
    path = Path(j.var("LOCKSMITH_HOME"), "github-token")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(TOKEN + "\n")
    j.secret_file("github-token", "github-checks-token")
    j.substitute(
        "GitHub replaced by a local checks stub (qa/fakes/github_checks.py) through "
        "GITHUB_API_URL; the classic token is a synthetic value written to github-token"
    )


@case(1, covers=["start", "names", "route", "policy"])
def test_route_key_and_policy_are_set(journey, stub):
    journey.prereq(GUIDE / "01-install.md", "home", "operator", "config")
    journey.prereq(GUIDE / "03-credential-custody.md", "sealing-key")
    journey.secret_file("credential-sealing.key", "credential-sealing-key")
    journey.env["GITHUB_API_URL"] = journey.pins["GITHUB_API_URL"] = stub.url
    write_token(journey)
    journey.start("start", ready=lambda: daemon_ready(journey, "LOCKSMITH_PORT"))
    journey.run("names")
    assert journey.var("CHECKS_ROUTE") == ROUTE
    out = journey.run("route").out
    assert "secret_ref: cs_" in out and TOKEN not in out
    out = journey.run("policy").out
    for p in C16:
        assert p in out, p
    shown = journey.sh(f"locksmith --format json tool request-policy {ROUTE} --show")
    assert shown.code == 0, shown.out
    assert json.loads(shown.out)["request_policy"] == POLICY
    got = journey.sh(f"locksmith --format json tool get {ROUTE}")
    assert got.code == 0 and TOKEN not in got.out
    assert "stored_bearer" in got.out, got.out
    assert stub.count() == 0


@case(2, covers=["agent", "discover", "check-runs", "annotations"], persona="AGT")
def test_agent_reads_check_runs_and_annotations(journey, stub):
    journey.run("agent")
    assert journey.var("TRIAGE_BOT_TOKEN").startswith("lk_")
    found = journey.run("discover").json
    assert found["name"] == ROUTE and found["request_policy"] == POLICY
    before = stub.count()
    out = journey.run("check-runs").out
    assert "example-code-health" in out and "failure" in out
    assert journey.var("FAILED_RUN") == str(gh.FAILING_RUN)
    out = journey.run("annotations").out
    assert "src/lib.rs:42 failure: Function too complex" in out
    hits = stub.records[before:]
    assert [(h.method, h.path) for h in hits] == [
        ("GET", f"/repos/{gh.OWNER}/{gh.REPO}/commits/{gh.SHA}/check-runs"),
        ("GET", f"/repos/{gh.OWNER}/{gh.REPO}/check-runs/{gh.FAILING_RUN}/annotations"),
    ]
    assert all(h.header("authorization") == f"Bearer {TOKEN}" for h in hits)
    assert all(h.header("x-locksmith-agent") is None for h in hits)


@case(3, kind="refusal", covers=["refused", "audit"], persona="AGT",
      codes=["request_not_allowed"])
def test_a_write_is_refused_before_dispatch(journey, stub):
    before = stub.count()
    out = journey.run("refused").out
    assert "HTTP 403" in out
    assert '"code":"request_not_allowed"' in out.replace(" ", "")
    assert stub.count() == before
    out = journey.run("audit").out
    assert "request_policy_denied" in out and "not_allowed" in out


@case(4, kind="corner", covers=["names", "route"])
def test_an_org_with_capitals_gets_a_lower_case_route(journey, stub):
    """AGENT-423: the page's own `names` and `route` steps, with an organization
    spelled with capitals. The route name is lower-cased; GITHUB_ORG keeps its case."""
    names = journey.page.step("names").code
    assert 'GITHUB_ORG="example-org"' in names, names
    names = names.replace('GITHUB_ORG="example-org"', 'GITHUB_ORG="Example-Org-Two"')
    route = journey.page.step("route").code
    out = journey.sh(
        f'{names}\n{route}\necho "route=$CHECKS_ROUTE org=$GITHUB_ORG"\n'
        'locksmith --format json tool get "$CHECKS_ROUTE"'
    )
    assert out.code == 0, out.out
    assert "route=github-checks-example-org-two org=Example-Org-Two" in out.out
    assert '"name": "github-checks-example-org-two"' in out.out or (
        '"name":"github-checks-example-org-two"' in out.out
    ), out.out
    assert "Example-Org-Two" in out.out  # the description keeps GitHub's spelling
    assert TOKEN not in out.out
    # Without the lower-casing step the route name is refused.
    raw = journey.sh(
        "locksmith tool put github-checks-Example-Org-Two "
        '--upstream "$GITHUB_API_URL" --auth none --broker --egress direct'
    )
    assert raw.code != 0, raw.out
    assert "invalid_name" in raw.out, raw.out
