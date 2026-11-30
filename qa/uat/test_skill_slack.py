"""The Slack service skill's examples, run as written (agent).

Page: skills/locksmith-slack/SKILL.md. Slack is replaced by the local stub in
qa/fakes/slack_api.py, which serves the Web API under `/api` and private
files under `/files-pri`. The operator side (two routes, sealed keys, the
workspace check, a method policy, an agent) is set up here with the CLI, as
the Slack service page tells an operator to; the skill is what the agent runs.

The Web API route is a broker route that declares the stub's workspace, so
`tool set-key` runs Slack's `auth.test` check against the stub. The agent's
binding carries a method policy, and the files route a request policy that
allows only file downloads. The tokens are synthetic and shaped unlike
Slack's.
"""

import json
import os
from pathlib import Path

import pytest

from fakes import slack_api as sl
from harness.uat import daemon_ready

REPO = Path(__file__).resolve().parents[2]
GUIDE = REPO / "docs" / "guide"
PAGE = "skills/locksmith-slack/SKILL.md"
PORTS = ("LOCKSMITH_PORT",)

API_ROUTE = "slack-example"
FILES_ROUTE = "slack-files-example"
ALLOW = "auth.test,conversations.list,conversations.history,chat.postMessage"
DENY = "admin.*,apps.*,team.*,users.profile.set"


def case(n, kind="positive", covers=(), codes=()):
    return pytest.mark.case(
        f"UAT-AGT-SS-CP{n}",
        area="UAT",
        kind=kind,
        covers=[f"skill:locksmith-slack#{c}" for c in covers],
        codes=list(codes),
    )


@pytest.fixture(scope="module")
def slack():
    stub = sl.SlackApi()
    try:
        yield stub
    finally:
        stub.close()


def operator(j, script):
    r = j.sh(script)
    assert r.code == 0, r.out
    return r.out


def seal(j, route, name, value):
    path = Path(j.var("LOCKSMITH_HOME"), name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(value)
    operator(j, f'locksmith tool set-key {route} < "$LOCKSMITH_HOME/{name}"')


def authorized(records):
    return all(r.header("authorization") == f"Bearer {sl.TOKEN}" for r in records)


@case(1, covers=["find-route", "whoami"])
def test_agent_finds_the_route_and_checks_its_identity(journey, slack):
    j = journey
    j.prereq(GUIDE / "01-install.md", "home", "operator", "config")
    j.prereq(GUIDE / "03-credential-custody.md", "sealing-key")
    j.secret_file("credential-sealing.key", "credential-sealing-key")
    j.canaries.add(sl.TOKEN, "slack-synthetic-token")
    j.start_from(
        GUIDE / "11-route-request-policy.md",
        "start",
        "daemon",
        ready=lambda: daemon_ready(j, "LOCKSMITH_PORT"),
    )
    operator(
        j,
        f"locksmith tool put {API_ROUTE} --upstream {slack.url}/api --auth none --broker "
        f"--no-identity-header --egress direct --slack-team-id {sl.TEAM_ID} "
        f"--metadata service=slack --description 'Slack Web API for {sl.TEAM}' > /dev/null",
    )
    operator(
        j,
        f"locksmith tool put {FILES_ROUTE} --upstream {slack.url} --auth none --broker "
        "--no-identity-header --egress direct --metadata service=slack "
        f"--description 'Slack files for {sl.TEAM}' > /dev/null",
    )
    # set-key on the Web API route runs auth.test against the stub first.
    seal(j, API_ROUTE, "slack-api-token", sl.TOKEN)
    assert authorized(slack.records_for("auth.test"))
    seal(j, FILES_ROUTE, "slack-files-token", sl.TOKEN)
    operator(
        j,
        f"locksmith tool request-policy {FILES_ROUTE} --allow 'GET /files-pri/**' > /dev/null",
    )
    operator(
        j,
        f"""
        locksmith --format json agent register --name chat-bot \
          --allowlist {API_ROUTE},{FILES_ROUTE} > "$LOCKSMITH_HOME/chat-bot.json"
        id="$(jq -r .public_id "$LOCKSMITH_HOME/chat-bot.json")"
        locksmith agent set-credential "$id" {API_ROUTE} --broker > /dev/null
        locksmith agent set-credential "$id" {FILES_ROUTE} --broker > /dev/null
        locksmith agent method-policy "$id" {API_ROUTE} \
          --allow '{ALLOW}' --deny '{DENY}' > /dev/null
    """,
    )
    token = json.loads(Path(j.var("LOCKSMITH_HOME"), "chat-bot.json").read_text())[
        "token"
    ]
    j.env |= {
        "LOCKSMITH_URL": f"http://127.0.0.1:{j.var('LOCKSMITH_PORT')}",
        "LOCKSMITH_TOKEN": token,
        "SLACK_ROUTE": API_ROUTE,
        "SLACK_FILES_ROUTE": FILES_ROUTE,
    }
    j.canaries.add(token, "agent-token")
    j.substitute(
        "Slack replaced by a local stub (qa/fakes/slack_api.py) behind a Web API "
        "route and a files route the run creates; the token is synthetic"
    )

    out = j.run("find-route").out
    assert f"{API_ROUTE}\tSlack Web API for {sl.TEAM}" in out, out
    assert f"{FILES_ROUTE}\tSlack files for {sl.TEAM}" in out, out
    before = len(slack.records_for("auth.test"))
    out = j.run("whoami").out
    assert out.strip() == f"{sl.TEAM} {sl.TEAM_ID} example-bot bot", out
    hits = slack.records_for("auth.test")[before:]
    assert len(hits) == 1 and authorized(hits)
    assert hits[0].header("authorization") != f"Bearer {token}"


@case(2, covers=["list-channels"])
def test_agent_pages_through_conversations_list(journey, slack):
    out = journey.run("list-channels").out
    names = [line.split("\t")[1] for line in out.strip().splitlines()]
    assert names == ["general", "builds", "releases"], out
    hits = slack.records_for("conversations.list")
    assert len(hits) == 2 and authorized(hits)
    assert "cursor=" in hits[0].body.decode() and sl.CURSOR.replace("=", "%3D") in (
        hits[1].body.decode()
    )
    assert journey.var("SLACK_CHANNEL") == sl.CHANNEL


@case(3, kind="refusal", covers=["refused", "not-ok"], codes=["method_not_allowed"])
def test_a_method_outside_the_policy_never_reaches_slack(journey, slack):
    before = slack.count()
    out = journey.run("refused").out
    assert "HTTP 403" in out and '"code":"method_not_allowed"' in out.replace(
        " ", ""
    ), out
    assert slack.count() == before
    out = journey.run("not-ok").out
    assert out.strip() == "slack error: channel_not_found", out
    assert slack.count() == before + 1


@case(4, covers=["post", "check-post", "download"])
def test_agent_posts_checks_history_and_downloads_a_file(journey, slack):
    out = journey.run("post").out
    assert out.startswith("posted "), out
    (posted,) = slack.posted
    assert posted["text"] == journey.var("SLACK_TEXT")
    (hit,) = slack.records_for("chat.postMessage")
    assert hit.header("content-type").startswith("application/json") and authorized(
        [hit]
    )
    # The history read meets one 429 and retries after Retry-After.
    slack.rate_limit_once("conversations.history")
    before = len(slack.records_for("conversations.history"))
    out = journey.run("check-post").out
    assert out.strip() == "already posted", out
    assert len(slack.records_for("conversations.history")) == before + 2
    before = slack.count()
    out = journey.run("download").out
    assert out == sl.FILE_TEXT, out
    (hit,) = slack.records[before:]
    assert (hit.method, hit.path) == ("GET", sl.FILE_PATH) and authorized([hit])
