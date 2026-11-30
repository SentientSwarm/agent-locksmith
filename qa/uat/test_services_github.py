"""The GitHub service page, run as written (operator, agent).

Page: docs/services/github.md. GitHub is replaced by two instances of the
local stub in qa/fakes/github_checks.py: one behind the API route, reached
through GITHUB_API_URL, and one behind the git route, reached through
GITHUB_URL. The classic token is a synthetic value written to the file the
page reads, shaped unlike a real GitHub token.

The stub answers 200 to every request the recommended deny list covers, so
CP3's refusals can only come from Locksmith.
"""

import base64
import json
import os
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from fakes import github_checks as gh
from harness.uat import daemon_ready

REPO = Path(__file__).resolve().parents[2]
GUIDE = REPO / "docs" / "guide"
PAGE = "docs/services/github.md"
PORTS = ("LOCKSMITH_PORT",)

TOKEN = "synthetic-classic-repo-token-sgh-0001"
BASIC = "Basic " + base64.b64encode(f"x-access-token:{TOKEN}".encode()).decode()
API_ROUTE = f"github-api-{gh.OWNER}"
GIT_ROUTE = f"github-git-{gh.OWNER}"
REPO_PATH = f"/repos/{gh.OWNER}/{gh.REPO}"

# One request per recommended deny rule: (rule, method, path). Each path is
# one an agent could plausibly send, and the stub would answer it with 200.
PROBES = [
    ("DELETE /**", "DELETE", f"{REPO_PATH}/git/refs/heads/old-feature"),
    ("PATCH /repos/*/*", "PATCH", REPO_PATH),
    ("POST /repos/*/*/transfer", "POST", f"{REPO_PATH}/transfer"),
    ("* /repos/*/*/hooks/**", "POST", f"{REPO_PATH}/hooks"),
    ("* /repos/*/*/keys/**", "POST", f"{REPO_PATH}/keys"),
    ("* /repos/*/*/collaborators/**", "PUT", f"{REPO_PATH}/collaborators/someone"),
    ("* /repos/*/*/actions/secrets/**", "GET", f"{REPO_PATH}/actions/secrets"),
    ("* /repos/*/*/actions/variables/**", "POST", f"{REPO_PATH}/actions/variables"),
    (
        "* /repos/*/*/actions/permissions/**",
        "PUT",
        f"{REPO_PATH}/actions/permissions/workflow",
    ),
    (
        "* /repos/*/*/actions/runners/**",
        "POST",
        f"{REPO_PATH}/actions/runners/registration-token",
    ),
    (
        "* /repos/*/*/dependabot/secrets/**",
        "PUT",
        f"{REPO_PATH}/dependabot/secrets/NPM_TOKEN",
    ),
    (
        "* /repos/*/*/codespaces/secrets/**",
        "PUT",
        f"{REPO_PATH}/codespaces/secrets/API_KEY",
    ),
    ("* /repos/*/*/environments/**", "PUT", f"{REPO_PATH}/environments/production"),
    (
        "PUT,POST,PATCH,DELETE /repos/*/*/branches/**",
        "PUT",
        f"{REPO_PATH}/branches/main/protection",
    ),
    ("* /repos/*/*/rulesets/**", "POST", f"{REPO_PATH}/rulesets"),
    ("* /orgs/**", "GET", f"/orgs/{gh.OWNER}/members"),
    ("* /organizations/**", "PATCH", "/organizations/456"),
    ("PUT,POST,PATCH,DELETE /user/**", "POST", "/user/keys"),
    ("* /repositories/**", "PATCH", "/repositories/123"),
    ("* /graphql", "POST", "/graphql"),
]


def case(n, kind="positive", covers=(), persona="OPR", codes=()):
    return pytest.mark.case(
        f"UAT-{persona}-SGH-CP{n}",
        area="UAT",
        kind=kind,
        covers=[f"services:github#{c}" for c in covers],
        codes=list(codes),
    )


@pytest.fixture(scope="module")
def stubs():
    api, git = gh.GithubChecks(), gh.GithubChecks()
    try:
        yield api, git
    finally:
        api.close()
        git.close()


def rule(text):
    methods, path = text.split(" ", 1)
    return {"methods": methods.split(","), "path": path}


def operator_json(j, script):
    r = j.sh(script)
    assert r.code == 0, r.out
    return json.loads(r.out)


def agent_call(j, method, path, body=b"{}"):
    """One request as the agent through the API route: (status, JSON body)."""
    url = f"http://127.0.0.1:{j.var('LOCKSMITH_PORT')}/api/{API_ROUTE}{path}"
    req = urllib.request.Request(
        url,
        data=None if method in ("GET", "HEAD") else body,
        method=method,
        headers={
            "Authorization": f"Bearer {j.var('REPO_BOT_TOKEN')}",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as res:
            return res.status, json.loads(res.read() or b"null")
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"null")


@case(
    1,
    covers=[
        "names",
        "api-route",
        "api-key",
        "api-policy",
        "git-route",
        "git-key",
        "git-policy",
        "agent",
        "discover",
    ],
)
def test_operator_creates_the_route_pair(journey, stubs):
    api, git = stubs
    j = journey
    j.prereq(GUIDE / "01-install.md", "home", "operator", "config")
    j.prereq(GUIDE / "03-credential-custody.md", "sealing-key")
    j.secret_file("credential-sealing.key", "credential-sealing-key")
    j.env["GITHUB_API_URL"] = j.pins["GITHUB_API_URL"] = api.url
    j.env["GITHUB_URL"] = j.pins["GITHUB_URL"] = git.url
    path = Path(j.var("LOCKSMITH_HOME"), "github-token")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(TOKEN + "\n")
    j.secret_file("github-token", "github-classic-token")
    j.canaries.add(BASIC, "github-git-basic")
    j.canaries.add(BASIC.split()[1], "github-git-basic-b64")
    j.substitute(
        "GitHub replaced by two local stubs (qa/fakes/github_checks.py) through "
        "GITHUB_API_URL and GITHUB_URL; the classic token is a synthetic value "
        "written to github-token"
    )
    j.start_from(
        GUIDE / "11-route-request-policy.md",
        "start",
        "daemon",
        ready=lambda: daemon_ready(j, "LOCKSMITH_PORT"),
    )

    j.run("names")
    assert (j.var("API_ROUTE"), j.var("GIT_ROUTE")) == (API_ROUTE, GIT_ROUTE)
    j.run("api-route")
    out = j.run("api-key").out
    assert "cs_" in out and TOKEN not in out, out
    j.run("api-policy")
    shown = operator_json(
        j, f"locksmith --format json tool request-policy {API_ROUTE} --show"
    )
    assert shown["request_policy"] == {
        "allow": [rule("* /**")],
        "deny": [rule(r) for r in gh.RECOMMENDED_DENY],
    }, shown
    j.run("git-route")
    out = j.run("git-key").out
    assert "cs_" in out and TOKEN not in out and BASIC not in out, out
    j.run("git-policy")
    shown = operator_json(
        j, f"locksmith --format json tool request-policy {GIT_ROUTE} --show"
    )
    assert shown["request_policy"] == {
        "allow": [rule(f"GET,POST /{gh.OWNER}/**")],
        "deny": [],
    }, shown
    got = operator_json(j, f"locksmith --format json tool get {GIT_ROUTE}")
    assert got["body_limit_bytes"] == 134217728, got
    assert got["timeouts"]["request_seconds"] == 1800, got
    for route in (API_ROUTE, GIT_ROUTE):
        got = operator_json(j, f"locksmith --format json tool get {route}")
        assert got["metadata"]["service"] == "github", got
        assert TOKEN not in json.dumps(got)

    j.run("agent")
    assert j.var("REPO_BOT_TOKEN").startswith("lk_")
    j.canaries.add(j.var("REPO_BOT_TOKEN"), "agent-token")
    out = j.run("discover").out
    lines = sorted(out.strip().splitlines())
    assert lines == [
        f"{API_ROUTE}\t/skill/locksmith-github",
        f"{GIT_ROUTE}\t/skill/locksmith-github",
    ], out
    assert api.count() == 0 and git.count() == 0


@case(2, covers=["pull", "push"], persona="AGT")
def test_agent_opens_a_pull_request_and_pushes(journey, stubs):
    api, git = stubs
    out = journey.run("pull").out
    assert out.strip() == f"https://github.com/{gh.OWNER}/{gh.REPO}/pull/{gh.PULL}", out
    (hit,) = api.records
    assert (hit.method, hit.path) == ("POST", f"{REPO_PATH}/pulls")
    assert hit.header("authorization") == f"Bearer {TOKEN}"
    assert json.loads(hit.body)["head"] == "docs-fix"
    assert hit.header("x-locksmith-agent") is None

    out = journey.run("push").out
    assert out.strip() == "HTTP 200", out
    (hit,) = git.records
    assert (hit.method, hit.path) == (
        "POST",
        f"/{gh.OWNER}/{gh.REPO}.git/git-receive-pack",
    )
    assert hit.header("authorization") == BASIC
    assert hit.body == b"0000"


@case(
    3, kind="refusal", covers=["refused"], persona="AGT", codes=["request_not_allowed"]
)
def test_every_recommended_deny_rule_refuses_before_dispatch(journey, stubs):
    api, git = stubs
    # Each probe hits its own rule first, and the stub would answer it 200.
    assert [p[0] for p in PROBES] == gh.RECOMMENDED_DENY
    for want, method, path in PROBES:
        assert gh.denied_rule(method, path) == want, (method, path)
        assert gh.respond(method, path, api.url)[0] == 200, (method, path)
    before = (api.count(), git.count())
    out = journey.run("refused").out
    assert "HTTP 403" in out, out
    assert '"code":"request_not_allowed"' in out.replace(" ", ""), out
    for want, method, path in PROBES:
        status, doc = agent_call(journey, method, path)
        assert status == 403, (want, method, path, status, doc)
        assert doc["error"]["code"] == "request_not_allowed", (want, doc)
    assert (api.count(), git.count()) == before
    rows = operator_json(
        journey,
        f'locksmith --format json audit query --agent "$REPO_BOT_ID" --tool {API_ROUTE}',
    )
    denied = [r for r in rows if r["event"] == "request_policy_denied"]
    assert len(denied) == len(PROBES) + 1, denied
    assert {r["details"]["reason"] for r in denied} == {"denied_by_rule"}, denied
