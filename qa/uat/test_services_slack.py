"""The Slack service page, run as written (operator, agent).

Page: docs/services/slack.md. Slack is replaced by the local stub in
qa/fakes/slack_api.py, which serves the Web API under `/api` (reached through
SLACK_API_URL) and private files under `/files-pri` (through SLACK_FILES_URL).
The route token, an app agent's bot token and a token of another workspace
are synthetic values shaped unlike Slack's, written to the files the page
reads.
"""

import json
import os
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from fakes import slack_api as sl
from harness.uat import daemon_ready

REPO = Path(__file__).resolve().parents[2]
GUIDE = REPO / "docs" / "guide"
PAGE = "docs/services/slack.md"
PORTS = ("LOCKSMITH_PORT",)

APP_TOKEN = "synthetic-slack-app-token-ssl-0002"
OTHER_TOKEN = "synthetic-slack-other-team-ssl-0003"
OTHER_TEAM = "T9876543210"
API_ROUTE = f"slack-{sl.TEAM}"
FILES_ROUTE = f"slack-files-{sl.TEAM}"
APPS_ROUTE = f"slack-apps-{sl.TEAM}"


def case(n, kind="positive", covers=(), persona="OPR", codes=()):
    return pytest.mark.case(
        f"UAT-{persona}-SSL-CP{n}",
        area="UAT",
        kind=kind,
        covers=[f"services:slack#{c}" for c in covers],
        codes=list(codes),
    )


@pytest.fixture(scope="module")
def slack():
    stub = sl.SlackApi(teams={APP_TOKEN: sl.TEAM_ID, OTHER_TOKEN: OTHER_TEAM})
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


def agent_call(j, token, route, method):
    """One Web API call as an agent: (status, JSON body)."""
    url = f"http://127.0.0.1:{j.var('LOCKSMITH_PORT')}/api/{route}/{method}"
    req = urllib.request.Request(
        url, data=b"", method="POST", headers={"Authorization": f"Bearer {token}"}
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as res:
            return res.status, json.loads(res.read() or b"null")
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"null")


def bearers(records):
    return {r.header("authorization") for r in records}


@case(
    1,
    covers=[
        "names",
        "api-route",
        "api-key",
        "files-route",
        "files-key",
        "files-policy",
        "agent",
        "app-route",
        "app-agent",
        "discover",
    ],
)
def test_operator_creates_the_routes_after_the_workspace_check(journey, slack):
    j = journey
    j.prereq(GUIDE / "01-install.md", "home", "operator", "config")
    j.prereq(GUIDE / "03-credential-custody.md", "sealing-key")
    j.secret_file("credential-sealing.key", "credential-sealing-key")
    j.env["SLACK_API_URL"] = j.pins["SLACK_API_URL"] = f"{slack.url}/api"
    j.env["SLACK_FILES_URL"] = j.pins["SLACK_FILES_URL"] = slack.url
    write_secret(j, "slack-token", sl.TOKEN)
    write_secret(j, "release-bot-token", APP_TOKEN)
    j.secret_file("slack-token", "slack-synthetic-token")
    j.secret_file("release-bot-token", "slack-synthetic-app-token")
    j.canaries.add(OTHER_TOKEN, "slack-other-team-token")
    j.substitute(
        "Slack replaced by a local stub (qa/fakes/slack_api.py) through "
        "SLACK_API_URL and SLACK_FILES_URL; the tokens are synthetic values "
        "written to slack-token and release-bot-token"
    )
    j.start_from(
        GUIDE / "11-route-request-policy.md",
        "start",
        "daemon",
        ready=lambda: daemon_ready(j, "LOCKSMITH_PORT"),
    )

    j.run("names")
    assert (j.var("SLACK_ROUTE"), j.var("SLACK_FILES_ROUTE")) == (
        API_ROUTE,
        FILES_ROUTE,
    )
    j.run("api-route")
    assert slack.count() == 0
    out = j.run("api-key").out
    assert "cs_" in out and sl.TOKEN not in out, out
    # The workspace check: one auth.test with the token, before sealing.
    checks = slack.records_for("auth.test")
    assert len(checks) == 1 and bearers(checks) == {f"Bearer {sl.TOKEN}"}
    j.run("files-route")
    out = j.run("files-key").out
    assert "cs_" in out and sl.TOKEN not in out, out
    assert len(slack.records_for("auth.test")) == 1  # no check on the files route
    j.run("files-policy")
    shown = operator_json(
        j, f"locksmith --format json tool request-policy {FILES_ROUTE} --show"
    )
    assert shown["request_policy"] == {
        "allow": [{"methods": ["GET"], "path": "/files-pri/**"}],
        "deny": [],
    }, shown
    got = operator_json(j, f"locksmith --format json tool get {API_ROUTE}")
    assert got["metadata"]["slack_team_id"] == sl.TEAM_ID, got
    for route in (API_ROUTE, FILES_ROUTE):
        got = operator_json(j, f"locksmith --format json tool get {route}")
        assert got["metadata"]["service"] == "slack", got
        assert sl.TOKEN not in json.dumps(got)

    j.run("agent")
    assert j.var("CHAT_BOT_TOKEN").startswith("lk_")
    j.canaries.add(j.var("CHAT_BOT_TOKEN"), "agent-token")

    before = len(slack.records_for("auth.test"))
    j.run("app-route")
    j.run("app-agent")
    assert j.var("RELEASE_BOT_TOKEN").startswith("lk_")
    j.canaries.add(j.var("RELEASE_BOT_TOKEN"), "app-agent-token")
    checks = slack.records_for("auth.test")[before:]
    assert len(checks) == 1 and bearers(checks) == {f"Bearer {APP_TOKEN}"}
    # The app agent's calls carry its own token, not the route key.
    status, doc = agent_call(j, j.var("RELEASE_BOT_TOKEN"), APPS_ROUTE, "auth.test")
    assert status == 200 and doc["team_id"] == sl.TEAM_ID, doc
    assert slack.records_for("auth.test")[-1].header("authorization") == (
        f"Bearer {APP_TOKEN}"
    )
    status, doc = agent_call(
        j, j.var("RELEASE_BOT_TOKEN"), APPS_ROUTE, "admin.users.list"
    )
    assert status == 403 and doc["error"]["code"] == "method_not_allowed", doc

    before = slack.count()
    out = j.run("discover").out
    lines = sorted(out.strip().splitlines())
    assert lines == sorted(
        [
            f"{API_ROUTE}\t/skill/locksmith-slack",
            f"{FILES_ROUTE}\t/skill/locksmith-slack",
        ]
    ), out
    assert slack.count() == before


@case(2, kind="refusal", covers=["rotate"], codes=["slack_workspace_mismatch"])
def test_a_token_for_another_workspace_is_refused(journey, slack):
    j = journey
    write_secret(j, "slack-token", OTHER_TOKEN)
    before = slack.count()
    out = j.run("rotate", expect=1).out
    assert "slack_workspace_mismatch" in out, out
    assert OTHER_TOKEN not in out, out
    hits = slack.records[before:]
    assert [(h.path, h.header("authorization")) for h in hits] == [
        ("/api/auth.test", f"Bearer {OTHER_TOKEN}")
    ]
    # The sealed key is unchanged: the agent still reaches Slack with it.
    status, doc = agent_call(j, j.var("CHAT_BOT_TOKEN"), API_ROUTE, "auth.test")
    assert status == 200 and doc["team_id"] == sl.TEAM_ID, doc
    assert slack.records[-1].header("authorization") == f"Bearer {sl.TOKEN}"
    # The files route kept its key too: `&&` stopped the second set-key.
    url = f"http://127.0.0.1:{j.var('LOCKSMITH_PORT')}/api/{FILES_ROUTE}{sl.FILE_PATH}"
    req = urllib.request.Request(
        url, headers={"Authorization": f"Bearer {j.var('CHAT_BOT_TOKEN')}"}
    )
    with urllib.request.urlopen(req, timeout=10) as res:
        assert res.read().decode() == sl.FILE_TEXT
    assert slack.records[-1].header("authorization") == f"Bearer {sl.TOKEN}"
    # Rotating with a token of the right workspace seals it on both routes.
    write_secret(j, "slack-token", sl.TOKEN)
    out = j.run("rotate").out
    assert out.count("cs_") == 2 and sl.TOKEN not in out, out


@case(
    3,
    kind="refusal",
    covers=["whoami", "refused"],
    persona="AGT",
    codes=["method_not_allowed"],
)
def test_allowed_method_succeeds_and_others_never_reach_slack(journey, slack):
    before = len(slack.records_for("auth.test"))
    out = journey.run("whoami").out
    assert out.strip() == f"true {sl.TEAM_ID} example-bot", out
    hits = slack.records_for("auth.test")[before:]
    assert len(hits) == 1 and bearers(hits) == {f"Bearer {sl.TOKEN}"}
    assert hits[0].header("x-locksmith-agent") is None

    before = slack.count()
    out = journey.run("refused").out
    assert "HTTP 403" in out, out
    assert '"code":"method_not_allowed"' in out.replace(" ", ""), out
    assert slack.count() == before
    rows = operator_json(
        journey,
        f'locksmith --format json audit query --agent "$CHAT_BOT_ID" --tool {API_ROUTE}',
    )
    assert any(r["event"] == "method_policy_denied" for r in rows), rows
