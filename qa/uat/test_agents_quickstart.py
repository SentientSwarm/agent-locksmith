"""The agent developer quickstart, run as written (agent).

Page: docs/agents/quickstart.md. The operator side is the quickstart's
checks-only GitHub route, set up here with the CLI; GitHub is the local checks
stub in qa/fakes/github_checks.py. The agent's token is written to the file the
page reads, and LOCKSMITH_URL and LOCKSMITH_SRC are preset so the page's
defaults point at this run's daemon and this checkout.

CP4 is the spec's UAT-AGT-AQ-CP1 promise: the skill fetched from
/skill/locksmith-github equals skills/locksmith-github/SKILL.md.
"""

import json
import os
from pathlib import Path

import pytest

from fakes import github_checks as gh
from harness.uat import daemon_ready

REPO = Path(__file__).resolve().parents[2]
GUIDE = REPO / "docs" / "guide"
PAGE = "docs/agents/quickstart.md"
PORTS = ("LOCKSMITH_PORT",)

# Synthetic, and shaped unlike a real GitHub token so secret scanners stay quiet.
TOKEN = "synthetic-classic-checks-token-agentqs-0001"
ROUTE = f"github-checks-{gh.OWNER}"
ALLOW = (
    "commits/*/check-runs",
    "commits/*/check-suites",
    "check-runs/*",
    "check-runs/*/annotations",
    "check-suites/*",
    "check-suites/*/check-runs",
)


def case(n, kind="positive", covers=(), codes=()):
    return pytest.mark.case(
        f"UAT-AGT-AQ-CP{n}",
        area="UAT",
        kind=kind,
        covers=[f"agents:quickstart#{c}" for c in covers],
        codes=list(codes),
    )


@pytest.fixture(scope="module")
def stub():
    s = gh.GithubChecks()
    try:
        yield s
    finally:
        s.close()


def operator(j, script):
    r = j.sh(script)
    assert r.code == 0, r.out
    return r.out


@case(1, covers=["env", "skill", "tools", "pick"])
def test_agent_reads_its_skill_and_picks_a_route(journey, stub):
    j = journey
    j.prereq(GUIDE / "01-install.md", "home", "operator", "config")
    j.prereq(GUIDE / "03-credential-custody.md", "sealing-key")
    j.secret_file("credential-sealing.key", "credential-sealing-key")
    j.canaries.add(TOKEN, "github-checks-synthetic-token")
    j.start_from(
        GUIDE / "11-route-request-policy.md",
        "start",
        "daemon",
        ready=lambda: daemon_ready(j, "LOCKSMITH_PORT"),
    )
    operator(
        j,
        f"locksmith tool put {ROUTE} --upstream {stub.url} --auth none --broker "
        "--no-identity-header --egress direct --metadata service=github "
        f"--description 'Read-only GitHub check runs for {gh.OWNER}.' > /dev/null",
    )
    key = Path(j.var("LOCKSMITH_HOME"), "github-token")
    fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(TOKEN + "\n")
    j.secret_file("github-token", "github-checks-token")
    operator(j, f'locksmith tool set-key {ROUTE} < "$LOCKSMITH_HOME/github-token"')
    allow = " ".join(f"--allow 'GET,HEAD /repos/{gh.OWNER}/*/{p}'" for p in ALLOW)
    operator(j, f"locksmith tool request-policy {ROUTE} {allow} > /dev/null")
    reg = operator(
        j,
        f"locksmith --format json agent register --name dev-bot --allowlist {ROUTE}",
    )
    agent = json.loads(reg)
    operator(j, f"locksmith agent set-credential {agent['public_id']} {ROUTE} --broker")
    j.canaries.add(agent["token"], "agent-token")

    # What the reader does by hand before the first marked step.
    agent_dir = Path(j.var("HOME"), "locksmith-agent")
    agent_dir.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(agent_dir / "token", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(agent["token"] + "\n")
    j.env |= {
        "LOCKSMITH_URL": f"http://127.0.0.1:{j.var('LOCKSMITH_PORT')}",
        "LOCKSMITH_SRC": str(REPO),
    }
    j.substitute(
        "GitHub replaced by the local checks stub (qa/fakes/github_checks.py) behind a "
        "checks-only route the run creates; the token is synthetic. LOCKSMITH_URL is "
        "this run's daemon and LOCKSMITH_SRC this checkout, so no clone runs"
    )

    out = j.run("env").out
    assert '"status":"ready"' in out, out
    assert j.var("LOCKSMITH_TOKEN") == agent["token"]
    out = j.run("skill").out
    assert "## Personalized for `dev-bot`" in out, out
    assert "## Service guide: GitHub" in out, out
    out = j.run("tools").out
    assert f"{ROUTE}\tgithub\t/skill/locksmith-github" in out, out
    out = j.run("pick").out
    assert out.strip() == ROUTE and j.var("ROUTE") == ROUTE, out
    assert stub.count() == 0


@case(2, covers=["repo", "call"])
def test_agent_makes_its_first_call(journey, stub):
    j = journey
    j.run("repo")
    assert j.var("GITHUB_REPO") == f"{gh.OWNER}/{gh.REPO}"
    out = j.run("call").out
    assert out.splitlines()[0] == "HTTP 200", out
    assert "failure" in out and "success" in out, out
    (hit,) = stub.records
    assert (hit.method, hit.path) == (
        "GET",
        f"/repos/{gh.OWNER}/{gh.REPO}/commits/{gh.SHA}/check-runs",
    )
    assert hit.header("authorization") == f"Bearer {TOKEN}"


@case(3, kind="refusal", covers=["refusal"], codes=["tool_not_allowed"])
def test_agent_reads_a_refusal(journey, stub):
    j = journey
    before = stub.count()
    out = j.run("refusal").out
    assert out.splitlines() == ["HTTP 403", "tool_not_allowed"], out
    assert stub.count() == before


@case(4, covers=["skills-dir", "copy", "compare", "fetch"])
def test_skills_install_by_copy_and_by_fetch(journey, stub):
    j = journey
    j.run("skills-dir")
    skills = Path(j.var("SKILLS_DIR"))
    assert skills == Path(j.var("HOME"), ".claude", "skills")
    j.run("copy")
    for name in ("locksmith", "locksmith-github"):
        assert (skills / name / "SKILL.md").read_bytes() == (
            REPO / "skills" / name / "SKILL.md"
        ).read_bytes()
    assert (skills / "locksmith" / "references" / "http.md").is_file()
    assert "locksmith-github matches" in j.run("compare").out
    out = j.run("fetch").out
    assert out.splitlines()[1] == "name: locksmith-github", out
    fetched = (skills / "locksmith-github" / "SKILL.md").read_bytes()
    assert fetched == (REPO / "skills" / "locksmith-github" / "SKILL.md").read_bytes()
    generic = (skills / "locksmith" / "SKILL.md").read_text()
    assert generic.startswith((REPO / "skills" / "locksmith" / "SKILL.md").read_text())
    assert stub.count() == 1
