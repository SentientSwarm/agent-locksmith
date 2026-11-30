"""The GitHub service skill's examples, run as written (agent).

Page: skills/locksmith-github/SKILL.md. GitHub is replaced by two local stubs:
the checks API stub in qa/fakes/github_checks.py (pagination and GraphQL
included) behind the API route, and a git smart-HTTP server in
qa/fakes/git_http.py behind the git route. The operator side (routes, sealed
keys, request policy, agent) is set up here with the CLI, as the GitHub
service page tells an operator to; the skill is what the agent runs.

The API route is fenced the way a broad token is: `* /**` with a deny list,
here without a `/graphql` rule so the skill's GraphQL example has a route
that allows it. The tokens are synthetic and shaped unlike GitHub's.
"""

import base64
import json
import os
from pathlib import Path

import pytest

from fakes import git_http
from fakes import github_checks as gh
from harness.uat import daemon_ready

REPO = Path(__file__).resolve().parents[2]
GUIDE = REPO / "docs" / "guide"
PAGE = "skills/locksmith-github/SKILL.md"
PORTS = ("LOCKSMITH_PORT",)

API_TOKEN = "synthetic-github-api-token-skill-0001"
GIT_TOKEN = (
    "Basic " + base64.b64encode(b"x-access-token:synthetic-git-skill-0001").decode()
)
API_ROUTE = f"github-api-{gh.OWNER}"
GIT_ROUTE = f"github-git-{gh.OWNER}"
DENY = [
    "DELETE /**",
    "PATCH /repos/*/*",
    "POST /repos/*/*/transfer",
    "* /repos/*/*/hooks/**",
    "* /repos/*/*/keys/**",
    "* /repos/*/*/collaborators/**",
    "* /repos/*/*/actions/secrets/**",
    "* /repos/*/*/actions/variables/**",
    "* /repos/*/*/environments/**",
    "PUT,POST,PATCH,DELETE /repos/*/*/branches/**",
    "* /repos/*/*/rulesets/**",
    "* /orgs/**",
    "PUT,POST,PATCH,DELETE /user/**",
    "* /repositories/**",
]
CHECK_RUNS = f"/repos/{gh.OWNER}/{gh.REPO}/commits/{gh.SHA}/check-runs"


def case(n, kind="positive", covers=(), codes=()):
    return pytest.mark.case(
        f"UAT-AGT-SG-CP{n}",
        area="UAT",
        kind=kind,
        covers=[f"skill:locksmith-github#{c}" for c in covers],
        codes=list(codes),
    )


@pytest.fixture(scope="module")
def stubs():
    api, git = gh.GithubChecks(), git_http.GitHttp()
    try:
        yield api, git
    finally:
        api.close()
        git.close()


def operator(j, script):
    r = j.sh(script)
    assert r.code == 0, r.out
    return r.out


def seal(j, route, name, value, *flags):
    path = Path(j.var("LOCKSMITH_HOME"), name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(value)
    operator(
        j,
        f'locksmith tool set-key {route} {" ".join(flags)} < "$LOCKSMITH_HOME/{name}"',
    )


@case(1, covers=["find-route", "repo", "check-runs"])
def test_agent_finds_the_route_and_reads_check_runs(journey, stubs):
    api, git = stubs
    j = journey
    j.prereq(GUIDE / "01-install.md", "home", "operator", "config")
    j.prereq(GUIDE / "03-credential-custody.md", "sealing-key")
    j.secret_file("credential-sealing.key", "credential-sealing-key")
    j.canaries.add(API_TOKEN, "github-api-synthetic-token")
    j.canaries.add(GIT_TOKEN, "github-git-synthetic-token")
    j.start_from(
        GUIDE / "11-route-request-policy.md",
        "start",
        "daemon",
        ready=lambda: daemon_ready(j, "LOCKSMITH_PORT"),
    )
    for route, up in ((API_ROUTE, api), (GIT_ROUTE, git)):
        operator(
            j,
            f"locksmith tool put {route} --upstream {up.url} --auth none --broker "
            "--no-identity-header --egress direct --metadata service=github "
            f"--description 'GitHub for {gh.OWNER}' > /dev/null",
        )
    seal(j, API_ROUTE, "github-api-token", API_TOKEN)
    seal(j, GIT_ROUTE, "github-git-token", GIT_TOKEN, "--header", "Authorization")
    deny = " ".join(f"--deny '{rule}'" for rule in DENY)
    operator(
        j,
        f"locksmith tool request-policy {API_ROUTE} --allow '* /**' {deny} > /dev/null",
    )
    operator(
        j,
        f"locksmith tool request-policy {GIT_ROUTE} --allow 'GET,POST /**' > /dev/null",
    )
    operator(
        j,
        f"""
        locksmith --format json agent register --name repo-bot \
          --allowlist {API_ROUTE},{GIT_ROUTE} > "$LOCKSMITH_HOME/repo-bot.json"
        id="$(jq -r .public_id "$LOCKSMITH_HOME/repo-bot.json")"
        locksmith agent set-credential "$id" {API_ROUTE} --broker > /dev/null
        locksmith agent set-credential "$id" {GIT_ROUTE} --broker > /dev/null
    """,
    )
    token = json.loads(Path(j.var("LOCKSMITH_HOME"), "repo-bot.json").read_text())[
        "token"
    ]
    j.env |= {
        "LOCKSMITH_URL": f"http://127.0.0.1:{j.var('LOCKSMITH_PORT')}",
        "LOCKSMITH_TOKEN": token,
        "GITHUB_ROUTE": API_ROUTE,
        "GIT_ROUTE": GIT_ROUTE,
    }
    j.canaries.add(token, "agent-token")
    j.substitute(
        "GitHub replaced by local stubs (qa/fakes/github_checks.py for the API, "
        "qa/fakes/git_http.py for git) through two routes the run creates; tokens are synthetic"
    )

    out = j.run("find-route").out
    assert f"{API_ROUTE}\tGitHub for {gh.OWNER}" in out, out
    assert f"{GIT_ROUTE}\tGitHub for {gh.OWNER}" in out, out
    j.run("repo")
    assert (
        j.var("GITHUB_REPO") == f"{gh.OWNER}/{gh.REPO}"
        and j.var("COMMIT_SHA") == gh.SHA
    )
    before = api.count()
    out = j.run("check-runs").out
    assert f"{gh.FAILING_RUN}\texample-code-health\tcode-health\tfailure" in out, out
    assert "src/lib.rs:42 Function too complex" in out, out
    hits = api.records[before:]
    assert [(h.method, h.path) for h in hits] == [
        ("GET", CHECK_RUNS),
        ("GET", f"/repos/{gh.OWNER}/{gh.REPO}/check-runs/{gh.FAILING_RUN}/annotations"),
    ]
    assert all(h.header("authorization") == f"Bearer {API_TOKEN}" for h in hits)


@case(2, covers=["paginate"])
def test_agent_follows_pagination_through_the_route(journey, stubs):
    api, _ = stubs
    before = api.count()
    out = journey.run("paginate").out
    lines = [line.split("\t")[0] for line in out.strip().splitlines()]
    assert lines == [str(gh.ACTIONS_RUN), str(gh.FAILING_RUN)], out
    hits = api.records[before:]
    # Page 2 came through Locksmith: the stub's own Link URL was rewritten.
    assert [h.path for h in hits] == [
        f"{CHECK_RUNS}?per_page=1",
        f"{CHECK_RUNS}?per_page=1&page=2",
    ]
    assert all(h.header("authorization") == f"Bearer {API_TOKEN}" for h in hits)


@case(3, kind="refusal", covers=["refused", "not-found"], codes=["request_not_allowed"])
def test_a_refused_write_never_reaches_github(journey, stubs):
    api, _ = stubs
    before = api.count()
    out = journey.run("refused").out
    assert "HTTP 403" in out and '"code":"request_not_allowed"' in out.replace(
        " ", ""
    ), out
    assert api.count() == before
    out = journey.run("not-found").out
    assert (
        "HTTP 404" in out and '"message": "Not Found"' in out and '"error"' not in out
    ), out
    assert api.records[-1].path == f"/repos/{gh.OWNER}/private-repo"


@case(4, covers=["graphql"])
def test_agent_queries_graphql(journey, stubs):
    api, _ = stubs
    out = journey.run("graphql").out
    assert out.strip() == gh.VIEWER, out
    last = api.records[-1]
    assert (last.method, last.path) == ("POST", "/graphql")
    assert last.header("authorization") == f"Bearer {API_TOKEN}"


@case(5, covers=["git"])
def test_agent_clones_over_the_git_route(journey, stubs):
    _, git = stubs
    out = journey.run("git").out
    assert "Initial commit" in out and git.head[:7] in out, out
    assert git.records, "git never reached the git route's upstream"
    assert all(r.header("authorization") == GIT_TOKEN for r in git.records)
    assert Path(journey.cwd, "demo", "README.md").read_text() == git_http.README
    # The bearer went only to Locksmith: no file in the agent's home holds it.
    token = journey.var("LOCKSMITH_TOKEN")
    for path in Path(journey.var("HOME")).rglob("*"):
        if path.is_file() and path.name != "repo-bot.json":
            assert token not in path.read_text(errors="replace"), path
