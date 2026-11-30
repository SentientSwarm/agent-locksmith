"""Route service in agent discovery (AGENT-414 F-003, spec C2):
docs/reference/cli-reference.md#route-service and the `service` / `skill` keys of
docs/reference/wire-contract.md#get-tools--kindtool-discovery.

A GitHub-shaped broker route against the local checks stub opts in with
`--metadata service=github` (SMK-AGT-025); a route whose upstream is
api.linear.app is inferred as linear without ever being called (SMK-AGT-026);
a service outside the four is refused and nothing changes (SMK-AGT-027).
"""

import pytest

from fakes.agt_support import enrol, sealing_key

case = pytest.mark.case
TOOLS = "agent.GET./tools"
PUT = "admin.PUT./admin/operator/tools/{name}"
# Synthetic, never a real token; it deliberately doesn't start with ghp_.
TOKEN = "synthetic-service-route-token-agt025-0001"
GH_ROUTE = "github-example-org"
LINEAR_ROUTE = "linear-example"
PLAIN_ROUTE = "plain-example"


@pytest.fixture(scope="module")
def svc(target_factory):
    from fakes import github_checks as gh

    stub = gh.GithubChecks()
    t = target_factory(label="agt-service", upstream=False,
                       env={"LOCKSMITH_CREDENTIAL_SEALING_KEY": sealing_key()})
    t.canaries.add(TOKEN, "service-route-synthetic-token")
    r = t.cli("tool", "put", GH_ROUTE, "--upstream", stub.url, "--auth", "none", "--broker",
              "--no-identity-header", "--egress", "direct", "--metadata", "service=github")
    assert r.code == 0, r.err
    assert t.cli("tool", "set-key", GH_ROUTE, stdin=TOKEN).code == 0
    for name, upstream in ((LINEAR_ROUTE, "https://api.linear.app"),
                           (PLAIN_ROUTE, f"{stub.url}/plain")):
        r = t.cli("tool", "put", name, "--upstream", upstream, "--auth", "none",
                  "--egress", "direct")
        assert r.code == 0, r.err
    agent = enrol(t, "qa-agt-service", [GH_ROUTE, LINEAR_ROUTE, PLAIN_ROUTE],
                  {GH_ROUTE: ["--broker"], LINEAR_ROUTE: ["--no-auth"],
                   PLAIN_ROUTE: ["--no-auth"]})
    yield t, agent, stub, gh
    stub.close()


def tools(t, agent) -> dict:
    resp = t.http("GET", "/tools", token=agent["token"])
    assert resp.status == 200, resp.text
    return {e["name"]: e for e in resp.json["tools"]}


@case("SMK-AGT-025", area="AGT", kind="positive", covers=[TOOLS, "cli.tool.put"])
def test_explicit_service_on_a_github_shaped_route(svc):
    """docs/reference/cli-reference.md#route-service — `--metadata service=github`
    names the service of a route whose host would not, and /tools lists `service`
    and `skill`; a route with no service has neither key, and the route still
    proxies to its upstream."""
    t, agent, stub, gh = svc
    entries = tools(t, agent)
    entry = entries[GH_ROUTE]
    assert entry["service"] == "github"
    assert entry["skill"] == "/skill/locksmith-github"
    assert "service" not in entries[PLAIN_ROUTE] and "skill" not in entries[PLAIN_ROUTE]
    sent = stub.count()
    res = t.http("GET", f"/api/{GH_ROUTE}/repos/{gh.OWNER}/{gh.REPO}/commits/{gh.SHA}/check-runs",
                 token=agent["token"])
    assert res.status == 200 and stub.count() == sent + 1, res.text
    assert stub.records[-1].header("authorization") == f"Bearer {TOKEN}"


@case("SMK-AGT-026", area="AGT", kind="positive", covers=[TOOLS])
def test_inferred_service_from_the_upstream_host(svc):
    """docs/reference/cli-reference.md#route-service — with no metadata, an upstream on
    api.linear.app is service linear. Discovery never calls the upstream."""
    t, agent, _, _ = svc
    entry = tools(t, agent)[LINEAR_ROUTE]
    assert entry["service"] == "linear"
    assert entry["skill"] == "/skill/locksmith-linear"
    shown = t.cli("tool", "get", LINEAR_ROUTE)
    assert shown.code == 0 and "service" not in (shown.json.get("metadata") or {})


@case("SMK-AGT-027", area="AGT", kind="refusal", covers=["cli.tool.put", PUT],
      codes=["invalid_metadata"])
def test_unknown_service_is_refused_and_nothing_changes(svc):
    """docs/reference/cli-reference.md#route-service — a service outside codex, github,
    linear and slack is refused with 400 invalid_metadata (CLI exit 1), and nothing is
    saved: the existing route keeps its row and discovery entry, a new name stays absent."""
    t, agent, _, _ = svc
    before = t.cli("tool", "get", LINEAR_ROUTE).json
    for name in (LINEAR_ROUTE, "gitlab-example"):
        r = t.cli("tool", "put", name, "--upstream", "https://gitlab.example.com/api/v4",
                  "--auth", "none", "--egress", "direct", "--metadata", "service=gitlab")
        assert r.code == 1 and "invalid_metadata" in r.err, (name, r.code, r.err)
    assert t.cli("tool", "get", LINEAR_ROUTE).json == before
    assert t.cli("tool", "get", "gitlab-example").code != 0
    entries = tools(t, agent)
    assert entries[LINEAR_ROUTE]["service"] == "linear"
    assert "gitlab-example" not in entries
