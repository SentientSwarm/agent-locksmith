"""A local Slack Web API stub for the Slack service skill (skills/locksmith-slack).

`SlackApi` serves synthetic JSON on 127.0.0.1, laid out as Slack lays it out:

    POST|GET /api/auth.test
    POST|GET /api/conversations.list      cursor-paginated, two pages
    POST|GET /api/conversations.history   one known channel
    POST     /api/chat.postMessage        appends to the channel's history
    GET      /files-pri/<team>-<file>/<name>   a private file download

A route for the Web API points at `<url>/api`, as a real one points at
`https://slack.com/api`; a files route points at `<url>`, as a real one points
at `https://files.slack.com`. Method arguments are read from the query
string, a form body or a JSON body, as Slack reads them.

Every answer except the file download is HTTP 200 with Slack's `ok` field.
`teams` maps extra synthetic tokens to a team id: `auth.test` answers each
with its team, and a token of the stub's own team (TEAM_ID) is authorized for
every method, as a second app's bot token would be. A token of another team
answers only `auth.test`, which is how Locksmith's workspace check refuses it.
A bearer other than these gets `ok:false invalid_auth`
(and 404 on the file path, which never answers JSON); an unknown method gets
`ok:false unknown_method`; an unknown channel gets `ok:false
channel_not_found`. `rate_limit_once(method)` makes the next call to that
method answer 429 with `Retry-After: 1`, as Slack does.

Records stay in memory and never reach evidence: they hold the Authorization
header Locksmith injects.
"""

from __future__ import annotations

import json
import time
from urllib.parse import parse_qs, urlsplit

from fakes.agt_upstream import Record, Upstream, _read_chunked, _UpstreamHandler

TOKEN = "synthetic-slack-route-token-0001"
TEAM_ID = "T0123456789"
TEAM = "example-workspace"
BOT_USER = "U0BOT00001"
BOT_ID = "B0123456789"
CHANNEL = "C0000000001"
FILE_ID = "F0123456789"
FILE_NAME = "build-report.txt"
FILE_PATH = f"/files-pri/{TEAM_ID}-{FILE_ID}/{FILE_NAME}"
FILE_URL = f"https://files.slack.com{FILE_PATH}"
FILE_TEXT = "build 42: 3 passed, 0 failed\n"

# Two pages of conversations.list; the cursor names the second.
CURSOR = "dGVhbTpDMDAwMDAwMDAwMw=="
_PAGES = {
    "": ([("C0000000001", "general"), ("C0000000002", "builds")], CURSOR),
    CURSOR: ([("C0000000003", "releases")], ""),
}


def _channel(cid: str, name: str) -> dict:
    return {
        "id": cid,
        "name": name,
        "is_channel": True,
        "is_private": False,
        "is_member": True,
    }


def _params(raw_path: str, headers: dict, body: bytes) -> dict:
    """Method arguments from the query, a form body or a JSON body."""
    params = {k: v[0] for k, v in parse_qs(urlsplit(raw_path).query).items()}
    ctype = (headers.get("content-type") or [""])[0].lower()
    if body and "application/json" in ctype:
        try:
            doc = json.loads(body)
        except ValueError:
            return params
        if isinstance(doc, dict):
            params |= {k: v for k, v in doc.items() if isinstance(v, (str, int))}
    elif body:
        params |= {k: v[0] for k, v in parse_qs(body.decode(errors="replace")).items()}
    return params


class SlackApi(Upstream):
    """Recording Slack Web API and files stub (see the module docstring)."""

    def __init__(self, token: str = TOKEN, teams: dict[str, str] | None = None) -> None:
        self.token = token
        self.teams = {token: TEAM_ID} | (teams or {})
        self.limited: set[str] = set()
        self.posted: list[dict] = []
        self.history: list[dict] = [
            {
                "type": "message",
                "user": "U0000000002",
                "text": "Build 42 is green",
                "ts": "1764500000.000100",
                "files": [
                    {
                        "id": FILE_ID,
                        "name": FILE_NAME,
                        "mimetype": "text/plain",
                        "url_private": FILE_URL,
                        "url_private_download": FILE_URL + "?download=1",
                    }
                ],
            },
        ]
        super().__init__(None)

    def rate_limit_once(self, method: str) -> None:
        """Answer the next call to `method` with 429 and `Retry-After: 1`."""
        with self.lock:
            self.limited.add(method)

    def records_for(self, method: str) -> list[Record]:
        with self.lock:
            return [
                r for r in self.records if urlsplit(r.path).path == f"/api/{method}"
            ]

    def respond(
        self, verb: str, raw_path: str, headers: dict, body: bytes
    ) -> tuple[int, str, bytes, dict]:
        """(status, content type, payload, extra headers) for one request."""
        path = urlsplit(raw_path).path
        bearer = (headers.get("authorization") or [""])[0].removeprefix("Bearer ")
        team = self.teams.get(bearer)
        authorized = team == TEAM_ID
        if path.startswith("/files-pri/"):
            if verb == "GET" and path == FILE_PATH and authorized:
                return 200, "text/plain", FILE_TEXT.encode(), {}
            return 404, "text/plain", b"Not Found", {}
        if not path.startswith("/api/"):
            return 404, "text/plain", b"Not Found", {}
        method = path.removeprefix("/api/")
        with self.lock:
            if method in self.limited:
                self.limited.discard(method)
                doc = {"ok": False, "error": "ratelimited"}
                return (
                    429,
                    "application/json",
                    json.dumps(doc).encode(),
                    {"Retry-After": "1"},
                )
        if method == "auth.test" and team is not None and team != TEAM_ID:
            doc = {"ok": True, "team": "other-workspace", "team_id": team}
            doc |= {"user": "other-bot", "user_id": BOT_USER, "bot_id": BOT_ID}
            return 200, "application/json; charset=utf-8", json.dumps(doc).encode(), {}
        doc = self._call(method, verb, _params(raw_path, headers, body), authorized)
        return 200, "application/json; charset=utf-8", json.dumps(doc).encode(), {}

    def _call(self, method: str, verb: str, args: dict, authorized: bool) -> dict:
        if not authorized:
            return {"ok": False, "error": "invalid_auth"}
        if method == "auth.test":
            return {
                "ok": True,
                "url": f"https://{TEAM}.slack.com/",
                "team": TEAM,
                "user": "example-bot",
                "team_id": TEAM_ID,
                "user_id": BOT_USER,
                "bot_id": BOT_ID,
                "is_enterprise_install": False,
            }
        if method == "conversations.list":
            cursor = str(args.get("cursor", ""))
            if cursor not in _PAGES:
                return {"ok": False, "error": "invalid_cursor"}
            channels, nxt = _PAGES[cursor]
            return {
                "ok": True,
                "channels": [_channel(*c) for c in channels],
                "response_metadata": {"next_cursor": nxt},
            }
        if method == "conversations.history":
            if args.get("channel") != CHANNEL:
                return {"ok": False, "error": "channel_not_found"}
            with self.lock:
                messages = list(reversed(self.history + self.posted))
            return {
                "ok": True,
                "messages": messages,
                "has_more": False,
                "response_metadata": {"next_cursor": ""},
            }
        if method == "chat.postMessage":
            if verb != "POST":
                return {"ok": False, "error": "invalid_request"}
            if args.get("channel") != CHANNEL:
                return {"ok": False, "error": "channel_not_found"}
            if not args.get("text"):
                return {"ok": False, "error": "no_text"}
            with self.lock:
                ts = f"{int(time.time())}.{len(self.posted) + 1:06d}"
                message = {
                    "type": "message",
                    "user": BOT_USER,
                    "bot_id": BOT_ID,
                    "text": str(args["text"]),
                    "ts": ts,
                }
                self.posted.append(message)
            return {"ok": True, "channel": CHANNEL, "ts": ts, "message": message}
        return {"ok": False, "error": "unknown_method"}


class _SlackHandler(_UpstreamHandler):
    def _serve(self) -> None:
        owner: SlackApi = self.server.owner
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            body = _read_chunked(self.rfile)
        headers: dict = {}
        for name, value in self.headers.items():
            headers.setdefault(name.lower(), []).append(value)
        owner.record(Record(self.command, self.path, headers, body))
        status, ctype, payload, extra = owner.respond(
            self.command, self.path, headers, body
        )
        if self.command == "HEAD":
            payload = b""
        try:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            for name, value in extra.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = _serve


SlackApi.handler = _SlackHandler
