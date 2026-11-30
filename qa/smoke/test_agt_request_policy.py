"""AGENT-412: route request policies (spec Choices C8, C15).

Real daemon + admin socket. F-003 covers the operator API
(PUT/GET/DELETE /admin/operator/{tools,models}/{name}/request-policy),
F-004 the CLI, F-005 enforcement on /api/<route> against a recording
upstream (SMK-AGT-103), F-008 discovery (SMK-AGT-104), and F-009 the route
PUT protocol-change refusal (SMK-AGT-105) and the fail-closed invalid stored
policy (SMK-AGT-106), and F-010 the read-only GitHub checks route against the
local stub in fakes/github_checks.py (SMK-AGT-107), and F-011 a deny-fenced
main GitHub route plus a git-shaped route against recording stubs (SMK-AGT-108),
and D-002 runs the cli-reference section's shell commands as written (SMK-AGT-109).
"""
import os
import re
import subprocess
import time
from pathlib import Path

import pytest

from fakes.agt_support import audit, put_tool
from fakes.cat_uds import uds

case = pytest.mark.case
ROUTES = {
    kind: {m: f"admin.{m}./admin/operator/{kind}/{{name}}/request-policy" for m in ("PUT", "GET", "DELETE")}
    for kind in ("tools", "models")
}
ALL = [eid for kind in ROUTES.values() for eid in kind.values()]
CHECKS = {"allow": [{"methods": ["GET", "HEAD"], "path": "/repos/example-org/*/commits/*/check-runs"}]}
ECHO = {**CHECKS, "deny": []}


@pytest.fixture(scope="module")
def rp(target_factory):
    t = target_factory(label="agt-request-policy")
    put_tool(t, "rp-checks", "https://api.github.example", "none", "--egress", "direct")
    model = t.cli("model", "put", "rp-model", "--upstream", "https://m.example", "--auth", "none")
    assert model.code == 0, model.err
    r = uds(t, "PUT", "/admin/operator/infra/rp-infra",
            {"upstream": "https://scanner.example", "auth": {"kind": "none"}, "egress": "direct"})
    assert r.status == 200, r.text
    r = uds(t, "PUT", "/admin/operator/tools/rp-native",
            {"upstream": "https://example.com/mcp", "auth": {"kind": "none"}, "egress": "direct",
             "protocol": "mcp_streamable_http", "mcp": {"protocol_version": "2025-11-25"}})
    assert r.status == 200, r.text
    yield t


def path(kind, name):
    return f"/admin/operator/{kind}/{name}/request-policy"


@case("SMK-AGT-100", area="AGT", kind="positive", covers=ALL)
def test_request_policy_set_show_clear(rp):
    """Operators set, show and clear a route's policy live, and each write is audited."""
    t = rp
    for kind, name in (("tools", "rp-checks"), ("models", "rp-model")):
        r = uds(t, "PUT", path(kind, name), CHECKS)
        assert r.status == 200, r.text
        assert r.json == {"registration": name, "request_policy": ECHO}
        r = uds(t, "GET", path(kind, name))
        assert r.status == 200 and r.json["request_policy"] == ECHO, r.text
        r = uds(t, "DELETE", path(kind, name))
        assert r.status == 200 and r.json == {"registration": name, "request_policy": None}, r.text
        r = uds(t, "GET", path(kind, name))
        assert r.status == 200 and r.json["request_policy"] is None, r.text
        changes = audit(t, name, "request_policy_changed")
        assert len(changes) == 2, changes
        assert all(c["decision"] == "allowed" for c in changes)


@case("SMK-AGT-101", area="AGT", kind="refusal", covers=ALL,
      codes=["invalid_credential", "invalid_request_policy", "unknown_name", "wrong_kind",
             "request_policy_unsupported"])
def test_request_policy_admin_refusals(rp):
    """Refused writes store nothing; those that found the route are audited as denied."""
    t = rp
    bad = [
        {"allow": []},
        {"allow": [{"methods": ["TRACE"], "path": "/x"}]},
        {"allow": [{"methods": ["GET"], "path": "/repos/../x"}]},
        {"allow": [{"methods": ["GET"], "path": "/repos/%2e"}]},
        {"allow": [{"methods": ["GET"], "path": "/repos/**/x"}]},
        {"allow": [{"methods": ["GET"], "path": "/x"}], "extra": True},
        "not json",
    ]
    for kind, name in (("tools", "rp-checks"), ("models", "rp-model")):
        for body in bad:
            r = uds(t, "PUT", path(kind, name), body)
            assert r.status == 400 and r.code == "invalid_request_policy", (body, r.text)
        assert uds(t, "GET", path(kind, name)).json["request_policy"] is None
        for method in ("PUT", "GET", "DELETE"):
            r = uds(t, method, path(kind, name), CHECKS if method == "PUT" else None, token="lk_nope.nope")
            assert r.status == 401 and r.code == "invalid_credential", r.text
            r = uds(t, method, path(kind, "rp-missing"), CHECKS if method == "PUT" else None)
            assert r.status == 404 and r.code == "unknown_name", r.text
    wrong = [("tools", "rp-model"), ("models", "rp-checks"), ("tools", "rp-infra"), ("models", "rp-infra")]
    for kind, name in wrong:
        for method in ("PUT", "GET", "DELETE"):
            r = uds(t, method, path(kind, name), CHECKS if method == "PUT" else None)
            assert r.status == 409 and r.code == "wrong_kind", (kind, name, method, r.text)
    for method in ("PUT", "GET", "DELETE"):
        r = uds(t, method, path("tools", "rp-native"), CHECKS if method == "PUT" else None)
        assert r.status == 400 and r.code == "request_policy_unsupported", r.text
    denied = audit(t, "rp-checks", "request_policy_changed")
    denied = [d for d in denied if d["decision"] == "denied"]
    # 7 invalid bodies + PUT and DELETE under /models.
    assert len(denied) == len(bad) + 2, denied
    native = audit(t, "rp-native", "request_policy_changed")
    assert [d["decision"] for d in native] == ["denied", "denied"]


CLI = ["cli.tool.request-policy", "cli.model.request-policy"]
CHECKS_RULE = "GET,HEAD /repos/example-org/*/commits/*/check-runs"


@case("SMK-AGT-102", area="AGT", kind="positive", covers=CLI)
def test_request_policy_cli(rp):
    """`locksmith {tool,model} request-policy` sets, shows and clears; bad rules send nothing."""
    t = rp
    put_tool(t, "rp-cli-tool", "https://api.github.example", "none", "--egress", "direct")
    model = t.cli("model", "put", "rp-cli-model", "--upstream", "https://m.example", "--auth", "none")
    assert model.code == 0, model.err
    for kind, name in (("tool", "rp-cli-tool"), ("model", "rp-cli-model")):
        r = t.cli(kind, "request-policy", name, "--allow", CHECKS_RULE,
                  "--allow", "GET /repos/example-org/*/check-runs/*", "--deny", "* /repos/*/*/hooks/**")
        assert r.code == 0, r.err
        assert r.json["registration"] == name
        policy = r.json["request_policy"]
        assert policy["allow"][0] == {"methods": ["GET", "HEAD"],
                                      "path": "/repos/example-org/*/commits/*/check-runs"}
        assert policy["deny"] == [{"methods": ["*"], "path": "/repos/*/*/hooks/**"}]
        r = t.cli(kind, "request-policy", name, "--show")
        assert r.code == 0 and r.json["request_policy"] == policy, r.err
        # A malformed rule is a usage error that names the rule; nothing is sent.
        r = t.cli(kind, "request-policy", name, "--allow", "GET/repos/x")
        assert r.code == 2 and "GET/repos/x" in r.err, r.err
        # A daemon refusal exits 1 with the code.
        r = t.cli(kind, "request-policy", name, "--allow", "GET /repos/../x")
        assert r.code == 1 and r.error_code == "invalid_request_policy", r.err
        assert t.cli(kind, "request-policy", name, "--show").json["request_policy"] == policy
        r = t.cli(kind, "request-policy", name, "--clear")
        assert r.code == 0 and r.json == {"registration": name, "request_policy": None}, r.err
        assert t.cli(kind, "request-policy", name, "--show").json["request_policy"] is None
        # Set, refused, clear: the usage error never reached the daemon.
        changes = audit(t, name, "request_policy_changed")
        assert [c["decision"] for c in changes] == ["allowed", "denied", "allowed"], changes


API = ["agent.ANY./api/{tool_name}/{*path}", "agent.ANY./api/{tool_name}/", "agent.ANY./api/{tool_name}"]
QUERY_SECRET = "qsecret-smk103"


@case("SMK-AGT-103", area="AGT", kind="refusal", covers=API, codes=["request_not_allowed"])
def test_request_policy_refuses_without_dispatch(rp):
    """A request outside the route's policy is 403 request_not_allowed, audited and
    logged, and nothing reaches the upstream; allowed requests and unpolicied routes pass."""
    from fakes.agt_support import enrol
    from fakes.agt_upstream import Upstream

    t = rp
    up = Upstream()
    try:
        put_tool(t, "rp-enforce", up.url, "none", "--egress", "direct")
        put_tool(t, "rp-open", up.url, "none", "--egress", "direct")
        a = enrol(t, "qa-rp-enforce", ["rp-enforce", "rp-open"],
                  {"rp-enforce": ["--no-auth"], "rp-open": ["--no-auth"]})
        r = t.cli("tool", "request-policy", "rp-enforce", "--allow", "GET,HEAD /items/*",
                  "--allow", "* /admin/**", "--deny", "DELETE /admin/**")
        assert r.code == 0, r.err
        refused = [
            ("DELETE", "/admin/x", None, "denied_by_rule"),
            ("POST", "/items/1", None, "not_allowed"),
            ("GET", f"/other/1?token={QUERY_SECRET}", None, "not_allowed"),
            ("GET", "/items/%31", None, "path_not_canonical"),
            ("GET", "/items/./1", None, "path_not_canonical"),
            ("GET", "/items/1/", None, "path_not_canonical"),
            ("GET", "", None, "path_not_canonical"),
            ("GET", "/", None, "path_not_canonical"),
            ("GET", "/items/1", {"X-HTTP-Method-Override": "DELETE"}, "method_override_header"),
        ]
        for method, path, headers, _ in refused:
            sent = up.count()
            res = t.http(method, f"/api/rp-enforce{path}", token=a["token"], headers=headers)
            assert res.status == 403 and res.code == "request_not_allowed", (method, path, res.text)
            assert res.json["error"]["type"] == "authorization_error"
            assert up.count() == sent, (method, path)
        for method, path in (("GET", "/items/1?page=2"), ("POST", "/admin/x/y")):
            sent = up.count()
            assert t.http(method, f"/api/rp-enforce{path}", token=a["token"]).status == 200
            assert up.count() == sent + 1 and up.last().path == path
        # The same refused requests reach an unpolicied route as before.
        for method, path, headers, _ in refused[:2]:
            sent = up.count()
            assert t.http(method, f"/api/rp-open{path}", token=a["token"], headers=headers).status == 200
            assert up.count() == sent + 1
        rows = audit(t, "rp-enforce", "request_policy_denied")
        assert sorted(r["details"]["reason"] for r in rows) == sorted(c[3] for c in refused), rows
        assert all(r["event_class"] == "security" and r["agent_public_id"] == a["id"] for r in rows)
        for _ in range(100):  # the operational log drains asynchronously
            logs = uds(t, "GET", "/admin/operator/logs?component=proxy&limit=1000")
            assert logs.status == 200, logs.text
            lines = [e for e in logs.json["logs"] if e["event"] == "request_policy_denied"]
            if len(lines) >= len(refused):
                break
            time.sleep(0.05)
        assert len(lines) == len(refused), lines
        assert all(entry["level"] == "info" for entry in lines)
        for text in (str(rows), str(lines)):
            assert QUERY_SECRET not in text and a["token"] not in text
    finally:
        up.close()


@case("SMK-AGT-104", area="AGT", kind="positive", covers=["agent.GET./tools", "agent.GET./skill"])
def test_request_policy_is_vended_in_discovery(rp):
    """An agent sees its route's policy in /tools and under the connection in the
    personalized /skill; a route without one carries no request_policy key, and the
    unauthenticated /skill names no route or rule (spec Choice C13, F-008)."""
    from fakes.agt_support import enrol

    t = rp
    desc = "Read check runs; use a commit SHA | `ref`"
    put_tool(t, "rp-vended", "https://api.github.example", "none", "--egress", "direct",
             "--description", desc)
    put_tool(t, "rp-unfenced", "https://api.github.example", "none", "--egress", "direct")
    a = enrol(t, "qa-rp-vended", ["rp-vended", "rp-unfenced"],
              {"rp-vended": ["--no-auth"], "rp-unfenced": ["--no-auth"]})
    r = t.cli("tool", "request-policy", "rp-vended",
              "--allow", "GET,HEAD /repos/example-org/*/commits/*/check-runs",
              "--allow", "* /**", "--deny", "DELETE /**")
    assert r.code == 0, r.err

    tools = t.http("GET", "/tools", token=a["token"])
    assert tools.status == 200, tools.text
    entries = tools.json if isinstance(tools.json, list) else tools.json["tools"]
    by_name = {e["name"]: e for e in entries}
    assert by_name["rp-vended"]["request_policy"] == {
        "allow": [
            {"methods": ["GET", "HEAD"], "path": "/repos/example-org/*/commits/*/check-runs"},
            {"methods": ["*"], "path": "/**"},
        ],
        "deny": [{"methods": ["DELETE"], "path": "/**"}],
    }
    assert "request_policy" not in by_name["rp-unfenced"]

    skill = t.http("GET", "/skill", token=a["token"])
    assert skill.status == 200, skill.text
    personal = skill.text.split("## Personalized for", 1)[1]
    section = personal.split("#### Request policy for `rp-vended`", 1)[1]
    assert personal.index("#### HTTP connections") < personal.index("#### Request policy for `rp-vended`")
    assert ("Allowed requests:\n\n- `GET,HEAD /repos/example-org/*/commits/*/check-runs`\n"
            "- `* /**`\n") in section
    assert "Refused requests:\n\n- `DELETE /**`\n" in section
    assert "403 `request_not_allowed` before any upstream call" in section
    assert "Read check runs; use a commit SHA &#124; &#96;ref&#96;" in personal
    assert "Request policy for `rp-unfenced`" not in personal

    anon = t.http("GET", "/skill")
    assert anon.status == 200, anon.text
    for leak in ("rp-vended", "Request policy for", "/repos/example-org/", desc):
        assert leak not in anon.text, leak


@case("SMK-AGT-105", area="AGT", kind="refusal", covers=["admin.PUT./admin/operator/tools/{name}"],
      codes=["request_policy_present"])
def test_route_put_refuses_protocol_change_while_a_policy_exists(rp):
    """A tool route that holds a policy can't become a native route: 409
    request_policy_present, nothing changes, and it works once cleared (spec Choice C11).
    A model can never be native (invalid_mcp is checked first), so the model PUT
    can't return the code; its policy survives the refused PUT all the same."""
    t = rp
    native = {"upstream": "https://example.com/mcp", "auth": {"kind": "none"}, "egress": "direct",
              "protocol": "mcp_streamable_http", "mcp": {"protocol_version": "2025-11-25"}}
    put_tool(t, "rp-present", "https://api.github.example", "none", "--egress", "direct")
    model = t.cli("model", "put", "rp-present-model", "--upstream", "https://m.example", "--auth", "none")
    assert model.code == 0, model.err
    for kind, name, code in (("tools", "rp-present", "request_policy_present"),
                             ("models", "rp-present-model", "invalid_mcp")):
        r = uds(t, "PUT", path(kind, name), CHECKS)
        assert r.status == 200, r.text
        r = uds(t, "PUT", f"/admin/operator/{kind}/{name}", native)
        assert r.status in (400, 409) and r.code == code, (kind, r.text)
        got = uds(t, "GET", f"/admin/operator/{kind}/{name}")
        assert got.status == 200, got.text
        assert got.json.get("protocol", "http") == "http", got.text
        assert got.json["upstream"] != native["upstream"], got.text
        assert uds(t, "GET", path(kind, name)).json["request_policy"] == ECHO
    assert uds(t, "PUT", "/admin/operator/tools/rp-present", native).code == "request_policy_present"
    # Cleared, the same change goes through.
    assert uds(t, "DELETE", path("tools", "rp-present")).status == 200
    r = uds(t, "PUT", "/admin/operator/tools/rp-present", native)
    assert r.status == 200, r.text


@case("SMK-AGT-106", area="AGT", kind="refusal", covers=API, codes=["request_policy_invalid"])
def test_invalid_stored_policy_fails_closed(target_factory):
    """A stored policy that no longer validates fails every request closed with
    503 request_policy_invalid and sends nothing upstream; the operator sees it and
    can clear it (spec Choice C10, F-006)."""
    import sqlite3

    from fakes.agt_support import enrol
    from fakes.agt_upstream import Upstream

    t = target_factory(label="agt-request-policy-invalid")
    up = Upstream()
    try:
        put_tool(t, "rp-broken", up.url, "none", "--egress", "direct")
        a = enrol(t, "qa-rp-broken", ["rp-broken"], {"rp-broken": ["--no-auth"]})
        assert uds(t, "PUT", path("tools", "rp-broken"), CHECKS).status == 200
        t.stop()
        db = sqlite3.connect(str(t.work / "locksmith.db"))
        try:
            with db:
                n = db.execute("UPDATE route_request_policies SET policy = ? WHERE registration = ?",
                               ('{"allow":[{"methods":["TRACE"],"path":"/x"}]}', "rp-broken")).rowcount
            assert n == 1
        finally:
            db.close()
        t.start_daemon()
        for method, p in (("GET", "/repos/example-org/r/commits/s/check-runs"), ("GET", ""), ("GET", "/")):
            sent = up.count()
            r = t.http(method, f"/api/rp-broken{p}", token=a["token"])
            assert r.status == 503 and r.code == "request_policy_invalid", (p, r.text)
            assert r.json["error"]["type"] == "availability_error"
            assert up.count() == sent, p
        rows = audit(t, "rp-broken")
        assert sum(1 for r in rows if (r.get("details") or {}).get("cause") == "request_policy_invalid") == 3, rows
        shown = uds(t, "GET", path("tools", "rp-broken"))
        assert shown.status == 200 and shown.json["request_policy"] is None, shown.text
        assert shown.json["request_policy_invalid"] is True
        assert uds(t, "DELETE", path("tools", "rp-broken")).status == 200
        sent = up.count()
        assert t.http("GET", "/api/rp-broken/x", token=a["token"]).status == 200
        assert up.count() == sent + 1
    finally:
        up.close()


# F-010: the read-only GitHub checks route (spec Choice C16). Synthetic, never a real
# token; it deliberately doesn't start with ghp_. Stub records hold it and stay in memory.
CHECKS_TOKEN = "synthetic-classic-checks-token-agt107-0001"
CHECKS_ROUTE = "github-checks-example-org"
CHECKS_DESC = ("Read-only GitHub check runs and suites for example-org. Use a full commit SHA: "
               "list check-runs for the commit, then read annotations of the failing run.")
C16 = [
    "/repos/example-org/*/commits/*/check-runs",
    "/repos/example-org/*/commits/*/check-suites",
    "/repos/example-org/*/check-runs/*",
    "/repos/example-org/*/check-runs/*/annotations",
    "/repos/example-org/*/check-suites/*",
    "/repos/example-org/*/check-suites/*/check-runs",
]


@case("SMK-AGT-107", area="AGT", kind="refusal",
      covers=[API[0], "cli.tool.put", "cli.tool.set-key", "cli.tool.request-policy",
              "cli.agent.set-credential", "agent.GET./tools", "agent.GET./skill"],
      codes=["request_not_allowed"])
def test_github_checks_route(target_factory):
    """An agent finds the failing check through a read-only checks route sealed with a
    classic-style token, and every other GitHub call is refused before dispatch (F-010)."""
    from fakes import github_checks as gh
    from fakes.agt_support import enrol, sealing_key

    stub = gh.GithubChecks()
    t = target_factory(label="agt-github-checks", upstream=False,
                       env={"LOCKSMITH_CREDENTIAL_SEALING_KEY": sealing_key()})
    t.canaries.add(CHECKS_TOKEN, "github-checks-synthetic-token")
    cli_out = []
    try:
        r = t.cli("tool", "put", CHECKS_ROUTE, "--upstream", stub.url, "--auth", "none", "--broker",
                  "--no-identity-header", "--egress", "direct", "--description", CHECKS_DESC)
        assert r.code == 0, r.err
        r = t.cli("tool", "set-key", CHECKS_ROUTE, stdin=CHECKS_TOKEN)
        assert r.code == 0, r.err
        cli_out.append(r.out + r.err)
        allow = [a for p in C16 for a in ("--allow", f"GET,HEAD {p}")]
        r = t.cli("tool", "request-policy", CHECKS_ROUTE, *allow)
        assert r.code == 0, r.err
        cli_out.append(r.out + r.err)
        assert r.json["request_policy"] == {
            "allow": [{"methods": ["GET", "HEAD"], "path": p} for p in C16], "deny": []}
        a = enrol(t, "qa-checks-reader", [CHECKS_ROUTE], {CHECKS_ROUTE: ["--broker"]})
        base = f"/api/{CHECKS_ROUTE}/repos/{gh.OWNER}/{gh.REPO}"

        def through(method, path, headers=None):
            sent = stub.count()
            res = t.http(method, path if path.startswith("/api/") else base + path,
                         token=a["token"], headers=headers)
            return res, stub.count() - sent

        # The agent finds the failing check and why, through Locksmith alone.
        res, n = through("GET", f"/commits/{gh.SHA}/check-runs")
        assert res.status == 200 and n == 1, res.text
        runs = res.json["check_runs"]
        assert {r["app"]["slug"] for r in runs} == {"github-actions", "example-code-health"}
        failing = [r for r in runs if r["conclusion"] == "failure"]
        assert len(failing) == 1, runs
        res, n = through("GET", f"/check-runs/{failing[0]['id']}/annotations")
        assert res.status == 200 and n == 1, res.text
        assert res.json[0]["title"] == "Function too complex"
        suite = failing[0]["check_suite"]["id"]
        for p in (f"/commits/{gh.SHA}/check-suites", f"/check-runs/{failing[0]['id']}",
                  f"/check-suites/{suite}", f"/check-suites/{suite}/check-runs"):
            res, n = through("GET", p)
            assert res.status == 200 and n == 1, (p, res.text)
        res, n = through("HEAD", f"/check-suites/{suite}")
        assert res.status == 200 and n == 1
        hits = stub.records[:]
        assert len(hits) == 7
        assert all(h.header("authorization") == f"Bearer {CHECKS_TOKEN}" for h in hits)
        assert all(h.header("x-locksmith-agent") is None for h in hits)

        # Everything else is refused before dispatch.
        other = f"/api/{CHECKS_ROUTE}/repos/other-org/{gh.REPO}/commits/{gh.SHA}/check-runs"
        refused = [
            ("POST", "/issues/1/comments", None, "not_allowed"),
            ("GET", "/issues", None, "not_allowed"),
            ("GET", other, None, "not_allowed"),
            ("POST", f"/check-runs/{failing[0]['id']}/rerequest", None, "not_allowed"),
            ("POST", f"/api/{CHECKS_ROUTE}/graphql", None, "not_allowed"),
            ("GET", f"/api/{CHECKS_ROUTE}/repos/{gh.OWNER}/{gh.REPO}%2Fx/commits/{gh.SHA}/check-runs",
             None, "path_not_canonical"),
            ("GET", f"/commits/{gh.SHA}/check-runs", {"X-HTTP-Method-Override": "POST"},
             "method_override_header"),
        ]
        for method, p, headers, _ in refused:
            res, n = through(method, p, headers)
            assert res.status == 403 and res.code == "request_not_allowed", (method, p, res.text)
            assert n == 0, (method, p)
        rows = audit(t, CHECKS_ROUTE, "request_policy_denied")
        assert sorted(r["details"]["reason"] for r in rows) == sorted(c[3] for c in refused), rows

        # The agent learns the route from Locksmith: description and policy.
        tools = t.http("GET", "/tools", token=a["token"])
        entries = tools.json if isinstance(tools.json, list) else tools.json["tools"]
        entry = {e["name"]: e for e in entries}[CHECKS_ROUTE]
        assert entry["description"] == CHECKS_DESC
        assert entry["request_policy"] == {
            "allow": [{"methods": ["GET", "HEAD"], "path": p} for p in C16], "deny": []}
        skill = t.http("GET", "/skill", token=a["token"]).text
        section = skill.split(f"#### Request policy for `{CHECKS_ROUTE}`", 1)[1]
        for p in C16:
            assert f"- `GET,HEAD {p}`\n" in section, p

        # The token never leaves custody: audit, operational logs and CLI output.
        logs = uds(t, "GET", "/admin/operator/logs?limit=1000")
        assert logs.status == 200, logs.text
        shown = t.cli("tool", "get", CHECKS_ROUTE)
        cli_out.append(shown.out + shown.err)
        everything = [str(audit(t, CHECKS_ROUTE, limit=200)), logs.text, *cli_out, t.log_text()]
        for text in everything:
            assert CHECKS_TOKEN not in text
    finally:
        stub.close()


# F-011: a deny-fenced main GitHub route (spec Choices C27, C28). Synthetic tokens only.
API_TOKEN = "synthetic-classic-api-token-agt108-0001"
GIT_TOKEN = "Basic c3ludGhldGljLWdpdDphZ3QxMDgtMDAwMQ=="  # base64 of a synthetic user:pass
API_ROUTE = "github-api-example-org"
GIT_ROUTE = "github-git-example-org"
C27_DENY = [
    "DELETE /**",
    "PATCH /repos/*/*",
    "POST /repos/*/*/transfer",
    "* /repos/*/*/hooks/**",
    "* /repos/*/*/keys/**",
    "* /repos/*/*/collaborators/**",
    "* /repos/*/*/actions/secrets/**",
    "PUT,POST,PATCH,DELETE /repos/*/*/branches/**",
    "* /repos/*/*/rulesets/**",
    "PUT,POST,PATCH,DELETE /orgs/**",
    # GitHub serves repository endpoints under /repositories/<id> too: a fence
    # that names only /repos/... is reachable around through the alias.
    "* /repositories/**",
]


@case("SMK-AGT-108", area="AGT", kind="refusal",
      covers=[API[0], "cli.tool.put", "cli.tool.set-key", "cli.tool.request-policy",
              "cli.agent.set-credential"],
      codes=["request_not_allowed"])
def test_deny_fenced_github_routes(target_factory):
    """A broad token behind `* /**` plus a deny list: pull requests, comments and git
    push requests reach the upstream, and every denied call (including encoded aliases)
    is refused before dispatch (F-011)."""
    from fakes.agt_support import enrol, sealing_key
    from fakes.agt_upstream import Reply, Upstream

    api, git = Upstream(), Upstream()
    # A body sent to a collection creates (201); everything else answers 200.
    api.routes["/"] = lambda path, body: Reply(
        status=201 if body and path.endswith(("/pulls", "/comments")) else 200,
        content_type="application/json", body=b'{"ok": true}')
    t = target_factory(label="agt-deny-fence", upstream=False,
                       env={"LOCKSMITH_CREDENTIAL_SEALING_KEY": sealing_key()})
    t.canaries.add(API_TOKEN, "github-api-synthetic-token")
    t.canaries.add(GIT_TOKEN, "github-git-synthetic-token")
    try:
        for route, up in ((API_ROUTE, api), (GIT_ROUTE, git)):
            r = t.cli("tool", "put", route, "--upstream", up.url, "--auth", "none", "--broker",
                      "--no-identity-header", "--egress", "direct")
            assert r.code == 0, r.err
        r = t.cli("tool", "set-key", API_ROUTE, stdin=API_TOKEN)
        assert r.code == 0, r.err
        r = t.cli("tool", "set-key", GIT_ROUTE, "--header", "Authorization", stdin=GIT_TOKEN)
        assert r.code == 0, r.err
        deny = [a for rule in C27_DENY for a in ("--deny", rule)]
        r = t.cli("tool", "request-policy", API_ROUTE, "--allow", "* /**", *deny)
        assert r.code == 0, r.err
        assert len(r.json["request_policy"]["deny"]) == len(C27_DENY), r.out
        r = t.cli("tool", "request-policy", GIT_ROUTE, "--allow", "* /**", "--deny", "DELETE /**")
        assert r.code == 0, r.err
        a = enrol(t, "qa-deny-fence", [API_ROUTE, GIT_ROUTE],
                  {API_ROUTE: ["--broker"], GIT_ROUTE: ["--broker"]})
        repo = "/repos/example-org/demo"

        def through(up, route, method, path, body=None):
            sent = len(up.records)
            res = t.http(method, f"/api/{route}{path}", token=a["token"], body=body)
            return res, up.records[sent:]

        # Pull requests and comments pass the fence.
        allowed = [
            ("POST", f"{repo}/pulls", {"title": "t", "head": "feature", "base": "main"}, 201),
            ("GET", f"{repo}/pulls/1", None, 200),
            ("POST", f"{repo}/issues/1/comments", {"body": "looks good"}, 201),
            ("PATCH", f"{repo}/pulls/1", {"title": "t2"}, 200),
        ]
        for method, p, body, status in allowed:
            res, hits = through(api, API_ROUTE, method, p, body)
            assert res.status == status, (method, p, res.status, res.text)
            assert len(hits) == 1 and hits[0].method == method and hits[0].path == p, hits
            assert hits[0].header("authorization") == f"Bearer {API_TOKEN}"

        # A git push's smart-HTTP requests pass the git route's fence, query kept.
        for method, p in (("GET", "/example-org/demo.git/info/refs?service=git-receive-pack"),
                          ("POST", "/example-org/demo.git/git-receive-pack")):
            res, hits = through(git, GIT_ROUTE, method, p, b"0000" if method == "POST" else None)
            assert res.status == 200, (method, p, res.text)
            assert len(hits) == 1 and hits[0].method == method and hits[0].path == p, hits
            assert hits[0].header("authorization") == GIT_TOKEN
        res, hits = through(git, GIT_ROUTE, "DELETE", "/example-org/demo.git/refs")
        assert res.status == 403 and res.code == "request_not_allowed" and not hits, res.text

        # Each denied call is refused before dispatch, deny winning over `* /**`.
        denied = [
            ("DELETE", repo),
            ("PATCH", repo),
            ("POST", f"{repo}/transfer"),
            ("POST", f"{repo}/hooks"),
            ("GET", f"{repo}/hooks/1/deliveries/2/attempts"),
            ("PUT", f"{repo}/collaborators/someone"),
            ("POST", f"{repo}/keys"),
            ("PUT", f"{repo}/actions/secrets/X"),
            ("PUT", f"{repo}/branches/feature/x/protection"),
            ("POST", f"{repo}/rulesets"),
            ("PATCH", "/orgs/example-org"),
            ("POST", "/repositories/123/hooks"),
            ("PATCH", "/repositories/123"),
            ("DELETE", f"{repo}/git/refs/heads/x"),
        ]
        encoded = [("DELETE", f"{repo}/hook%73/1"), ("POST", f"{repo}/%68ooks")]
        for method, p in denied + encoded:
            res, hits = through(api, API_ROUTE, method, p, {"x": 1} if method != "GET" else None)
            assert res.status == 403 and res.code == "request_not_allowed", (method, p, res.text)
            assert res.json["error"]["type"] == "authorization_error"
            assert not hits, (method, p, hits)
        rows = audit(t, API_ROUTE, "request_policy_denied", limit=200)
        assert sorted(r["details"]["reason"] for r in rows) == sorted(
            ["denied_by_rule"] * len(denied) + ["path_not_canonical"] * len(encoded)), rows
        assert len(api.records) == len(allowed)

        # Neither token leaves custody.
        logs = uds(t, "GET", "/admin/operator/logs?limit=1000")
        assert logs.status == 200, logs.text
        texts = [str(audit(t, API_ROUTE, limit=200)), str(audit(t, GIT_ROUTE, limit=200)),
                 logs.text, t.log_text()]
        for route in (API_ROUTE, GIT_ROUTE):
            shown = t.cli("tool", "get", route)
            texts.append(shown.out + shown.err)
        for text in texts:
            assert API_TOKEN not in text and GIT_TOKEN not in text
            assert GIT_TOKEN.split()[1] not in text
    finally:
        api.close()
        git.close()


# D-002: every shell command in docs/reference/cli-reference.md#route-request-policy
# runs as written against a real daemon, and does what the section says.
DOC = Path(__file__).resolve().parents[2] / "docs" / "reference" / "cli-reference.md"


def doc_commands(heading="### Route request policy"):
    """The section's bash blocks as commands: continuations joined, comments dropped."""
    text = DOC.read_text()
    section = text.split(f"\n{heading}\n", 1)[1].split("\n### ", 1)[0]
    commands = []
    for block in re.findall(r"```bash\n(.*?)```", section, re.S):
        joined = re.sub(r"\\\n\s*", " ", block)
        commands += [c.strip() for c in joined.splitlines() if c.strip() and not c.lstrip().startswith("#")]
    return commands


@case("SMK-AGT-109", area="AGT", kind="positive",
      covers=[API[0], "cli.tool.request-policy", ROUTES["tools"]["PUT"]],
      codes=["request_not_allowed"])
def test_cli_reference_commands_run_as_written(target_factory):
    """The cli-reference section's commands set, show and clear policies through the
    CLI and the admin API exactly as written, and the resulting policies refuse and
    admit what the section says."""
    from fakes.agt_upstream import Upstream

    t = target_factory(label="agt-request-policy-doc", upstream=False)
    up = Upstream()
    try:
        run_doc_commands(t, up)
    finally:
        up.close()


def run_doc_commands(t, up):
    from fakes.agt_support import enrol

    checks, api = "github-checks-example-org", "github-api-example-org"
    for name in (checks, api):
        put_tool(t, name, up.url, "none", "--egress", "direct")
    commands = doc_commands()
    assert len(commands) >= 5 and sum("curl" in c for c in commands) == 1, commands
    env = {k: v for k, v in os.environ.items() if not k.startswith("LOCKSMITH_")}
    env.update(PATH=f"{t.bins}:{env['PATH']}", LOCKSMITH_SOCKET=str(t.socket),
               LOCKSMITH_OP_TOKEN=t.op_token)
    for command in commands:
        proc = subprocess.run(["bash", "-c", command], env=env, capture_output=True,
                              text=True, timeout=60, check=False)
        t.bundle.transcript(t.current_case, "doc-command",
                            f"$ {command}\nexit {proc.returncode}\n--- stdout\n{proc.stdout}"
                            f"\n--- stderr\n{proc.stderr}")
        assert proc.returncode == 0, (command, proc.stderr)

    # End state: the curl PUT replaced the cleared checks policy; the deny fence stands.
    r = uds(t, "GET", path("tools", checks))
    assert r.json["request_policy"] == {
        "allow": [{"methods": ["GET", "HEAD"], "path": "/repos/example-org/*/check-runs/*"}],
        "deny": []}, r.text
    fence = uds(t, "GET", path("tools", api)).json["request_policy"]
    assert fence["allow"] == [{"methods": ["*"], "path": "/**"}]
    assert len(fence["deny"]) == 4, fence

    a = enrol(t, "qa-doc-reader", [checks, api], {checks: ["--no-auth"], api: ["--no-auth"]})
    cases = [
        (checks, "GET", "/repos/example-org/demo/check-runs/1", 200),
        (checks, "GET", "/repos/example-org/demo/commits/abc/check-runs", 403),
        (checks, "GET", "/repos/example-org/demo/check-runs/1?filter=latest", 200),
        (api, "GET", "/repos/o/r/pulls", 200),
        (api, "DELETE", "/repos/o/r", 403),
        (api, "POST", "/repos/o/r/hooks", 403),
        (api, "PUT", "/repos/o/r/branches/feature/x/protection", 403),
        (api, "GET", "/repos/o/r/hook%73", 403),
    ]
    for route, method, p, status in cases:
        before = up.count()
        res = t.http(method, f"/api/{route}{p}", token=a["token"])
        assert res.status == status, (route, method, p, res.text)
        if status == 403:
            assert res.code == "request_not_allowed" and up.count() == before, (method, p)
        else:
            assert up.count() == before + 1, (method, p)
