"""Journey 0: the quickstart, from install to an agent's first call (operator, agent).

Guide: docs/guide/00-quickstart.md. GitHub is replaced by the local checks
stub in qa/fakes/github_checks.py, reached through GITHUB_API_URL, and the
classic token by a synthetic value written to the file the page reads.

CP1 also checks the page itself: its config block is journey 1's
byte for byte, and the page names none of the project's internal terms.
"""

import json
import os
import re
import urllib.request
from pathlib import Path

import pytest

from fakes import github_checks as gh
from harness.guide import load
from harness.uat import daemon_ready

GUIDE = Path(__file__).resolve().parents[2] / "docs" / "guide"
PAGE = "00-quickstart.md"
PORTS = ("LOCKSMITH_PORT",)

# Synthetic, and shaped unlike a real GitHub token so secret scanners stay quiet.
TOKEN = "synthetic-classic-checks-token-uat00-0001"
ROUTE = f"github-checks-{gh.OWNER}"
# Spec tags, ticket ids and phase names mean nothing to a new operator.
INTERNAL = re.compile(
    r"\bSM0[0-9]\b|\bD[0-9]\b|X/X/Y|WEM-[0-9]|AGENT-[0-9]|\bPhase [A-J][0-9]?\b"
    r"|\bT[0-9]+\.[0-9]+\b|\bINF-[0-9]"
)


def case(n, kind="positive", covers=(), persona="OPR", codes=()):
    return pytest.mark.case(
        f"UAT-{persona}-00-CP{n}",
        area="UAT",
        kind=kind,
        covers=[f"guide:00-quickstart#{c}" for c in covers],
        codes=list(codes),
    )


@pytest.fixture(scope="module")
def stub():
    s = gh.GithubChecks()
    try:
        yield s
    finally:
        s.close()


def operator_json(j, script):
    r = j.sh(script)
    assert r.code == 0, r.out
    return json.loads(r.out)


@case(1, covers=["versions", "home", "keys", "config", "start", "ready"])
def test_daemon_starts_ready(journey, stub):
    j = journey
    # The page's own promises: journey 1's config, and no internal terms.
    quick = load(GUIDE / PAGE).step("config").code
    assert quick == load(GUIDE / "01-install.md").step("config").code
    assert INTERNAL.findall((GUIDE / PAGE).read_text()) == []
    out = j.run("versions").out
    info = json.loads(j.sh("locksmithd --build-info").out)
    assert f"locksmithd {info['version']}" in out, out
    j.run("home")
    assert "operator token loaded" in j.run("keys").out
    j.secret_file("credential-sealing.key", "credential-sealing-key")
    j.run("config")
    j.start("start", ready=lambda: daemon_ready(j, "LOCKSMITH_PORT"))
    out = j.run("ready").out
    with urllib.request.urlopen(
        f"http://127.0.0.1:{j.var('LOCKSMITH_PORT')}/readyz", timeout=5
    ) as r:
        assert r.status == 200
    assert out.strip(), out


@case(2, covers=["names", "route", "policy", "agent"])
def test_route_key_agent_grant_and_binding(journey, stub):
    j = journey
    j.env["GITHUB_API_URL"] = j.pins["GITHUB_API_URL"] = stub.url
    path = Path(j.var("LOCKSMITH_HOME"), "github-token")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(TOKEN + "\n")
    j.secret_file("github-token", "github-checks-token")
    j.substitute(
        "GitHub replaced by a local checks stub (qa/fakes/github_checks.py) through "
        "GITHUB_API_URL; the classic token is a synthetic value written to github-token"
    )

    j.run("names")
    assert j.var("ROUTE") == ROUTE
    out = j.run("route").out
    assert "cs_" in out and TOKEN not in out, out
    j.run("policy")
    route = operator_json(j, f"locksmith --format json tool get {ROUTE}")
    assert route["metadata"]["service"] == "github", route
    assert "stored_bearer" in json.dumps(route), route
    assert TOKEN not in json.dumps(route)
    shown = operator_json(
        j, f"locksmith --format json tool request-policy {ROUTE} --show"
    )
    assert len(shown["request_policy"]["allow"]) == 6, shown

    j.run("agent")
    assert j.var("AGENT_TOKEN").startswith("lk_")
    j.canaries.add(j.var("AGENT_TOKEN"), "agent-token")
    agent = operator_json(j, 'locksmith --format json agent get "$AGENT_ID"')
    assert agent["tool_allowlist"] == [ROUTE], agent
    creds = operator_json(
        j, 'locksmith --format json agent credentials list "$AGENT_ID"'
    )
    assert [(c["registration"], c["auth_spec"]) for c in creds] == [
        (ROUTE, {"kind": "broker"})
    ], creds
    assert stub.count() == 0


@case(3, covers=["agent-env", "skill", "call"], persona="AGT")
def test_agent_reads_its_skill_and_calls_github(journey, stub):
    j = journey
    j.run("agent-env")
    out = j.run("skill").out
    assert "## Service guide: GitHub" in out, out
    skill = Path(j.var("LOCKSMITH_HOME"), "skill.md").read_text()
    assert f"`{ROUTE}`" in skill, skill[:2000]
    out = j.run("call").out
    assert out.splitlines()[0] == "HTTP 200", out
    assert "failure" in out and "success" in out, out
    (hit,) = stub.records
    assert (hit.method, hit.path) == (
        "GET",
        f"/repos/{gh.OWNER}/{gh.REPO}/commits/{gh.SHA}/check-runs",
    )
    assert hit.header("authorization") == f"Bearer {TOKEN}"
    assert hit.header("x-locksmith-agent") is None
