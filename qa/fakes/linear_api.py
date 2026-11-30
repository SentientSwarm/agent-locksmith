"""A local Linear GraphQL API stub for the Linear service skill (skills/locksmith-linear).

`LinearApi` serves one workspace on 127.0.0.1, laid out as Linear lays it out:

    POST /graphql      {"query": "...", "variables": {...}}

A route points at `<url>`, as a real one points at `https://api.linear.app`.
The stub reads queries by the root fields they name, not with a GraphQL
parser, and answers three of them:

    viewer { name organization { urlKey } }
    issue(id:)                 by identifier (EX-1) or id; with comments
    commentCreate(input:)      input from variables: {issueId, body}

Answers carry the whole object, not only the selected fields.

Errors follow Linear's shapes:

- an Authorization header other than a known synthetic key sent bare (no
  `Bearer ` prefix) answers 401 with an `errors` array;
- a body that isn't a JSON object with a `query` string, unbalanced braces
  or parentheses, or a query naming none of the three fields answers 400
  with an `errors` array;
- a valid query for a missing issue answers 200 with `data` null and an
  `errors` array, as Linear does.

`url_key` names the workspace, so two stubs can stand in for two
workspaces. `viewers` maps more synthetic keys to the viewer each acts as,
so one stub can stand in for several people's keys in one workspace. Records stay in memory and never reach evidence: they hold the
Authorization header Locksmith injects.
"""

from __future__ import annotations

import json
import re
import uuid

from fakes.agt_upstream import Record, Upstream, _read_chunked, _UpstreamHandler

KEY = "synthetic-linear-route-key-0001"
URL_KEY = "example-workspace"
VIEWER = "Example Agent"
ISSUE = "EX-1"
ISSUE_ID = "00000000-0000-4000-8000-000000000001"
ISSUE_TITLE = "Flaky build on main"
MISSING = "EX-404"

_ROOTS = ("commentCreate", "issue", "viewer")


def _error(message: str, code: str, **extra) -> dict:
    return {"message": message, "extensions": {"code": code, **extra}}


def _balanced(query: str) -> bool:
    depth = {"{": 0, "(": 0}
    pairs = {"}": "{", ")": "("}
    for ch in query:
        if ch in depth:
            depth[ch] += 1
        elif ch in pairs:
            depth[pairs[ch]] -= 1
            if depth[pairs[ch]] < 0:
                return False
    return all(v == 0 for v in depth.values())


def _roots(query: str) -> list[str]:
    """The answered root fields a query names (word match, `issue` not `issues`)."""
    return [f for f in _ROOTS if re.search(rf"\b{f}\b(?!s)", query)]


class LinearApi(Upstream):
    """Recording Linear GraphQL stub (see the module docstring)."""

    def __init__(
        self,
        key: str = KEY,
        url_key: str = URL_KEY,
        viewers: dict[str, str] | None = None,
    ) -> None:
        self.key = key
        self.url_key = url_key
        self.viewers = {key: VIEWER, **(viewers or {})}
        self.comments: list[dict] = [
            {"id": str(uuid.UUID(int=1)), "body": "Seen twice this week"},
        ]
        super().__init__(None)

    def records_for(self, field: str) -> list[Record]:
        """Requests whose query names `field` as a root field."""
        with self.lock:
            records = list(self.records)
        hits = []
        for r in records:
            try:
                query = json.loads(r.body).get("query", "")
            except (ValueError, AttributeError):
                continue
            if isinstance(query, str) and field in _roots(query):
                hits.append(r)
        return hits

    def issue(self) -> dict:
        with self.lock:
            nodes = [dict(c) for c in self.comments]
        return {
            "id": ISSUE_ID,
            "identifier": ISSUE,
            "title": ISSUE_TITLE,
            "url": f"https://linear.app/{self.url_key}/issue/{ISSUE}",
            "state": {"name": "In Progress"},
            "comments": {"nodes": nodes},
        }

    def respond(
        self, verb: str, path: str, headers: dict, body: bytes
    ) -> tuple[int, dict]:
        """(status, JSON answer) for one request."""
        if path.split("?", 1)[0] != "/graphql" or verb != "POST":
            return 404, {"errors": [_error("Not found", "NOT_FOUND")]}
        caller = (headers.get("authorization") or [""])[0]
        if caller not in self.viewers:
            return 401, {
                "errors": [
                    _error(
                        "Authentication required, not authenticated",
                        "AUTHENTICATION_ERROR",
                    )
                ]
            }
        try:
            doc = json.loads(body)
        except ValueError:
            doc = None
        if not isinstance(doc, dict) or not isinstance(doc.get("query"), str):
            return 400, {
                "errors": [_error("Must provide query string.", "BAD_USER_INPUT")]
            }
        query = doc["query"]
        variables = doc.get("variables") or {}
        if not isinstance(variables, dict):
            return 400, {
                "errors": [_error("Variables must be an object.", "BAD_USER_INPUT")]
            }
        if not query.strip() or not _balanced(query):
            return 400, {
                "errors": [
                    _error(
                        "Syntax Error: Expected Name, found <EOF>.",
                        "GRAPHQL_PARSE_FAILED",
                    )
                ]
            }
        roots = _roots(query)
        if not roots:
            return 400, {
                "errors": [
                    _error(
                        "Cannot query field on type Query.", "GRAPHQL_VALIDATION_FAILED"
                    )
                ]
            }
        data: dict = {}
        errors: list[dict] = []
        for field in roots:
            value, error = getattr(self, f"_{field}")(query, variables, caller)
            data[field] = value
            if error:
                errors.append({**error, "path": [field]})
        if errors:
            return 200, {"data": None, "errors": errors}
        return 200, {"data": data}

    def _viewer(self, query: str, variables: dict, caller: str) -> tuple[dict, None]:
        return {
            "id": str(uuid.UUID(int=42)),
            "name": self.viewers[caller],
            "organization": {"name": "Example Workspace", "urlKey": self.url_key},
        }, None

    def _find(self, ident) -> dict | None:
        return self.issue() if ident in (ISSUE, ISSUE_ID) else None

    def _issue(
        self, query: str, variables: dict, caller: str
    ) -> tuple[dict | None, dict | None]:
        literal = re.search(r'issue\s*\(\s*id\s*:\s*"([^"]*)"', query)
        ident = literal.group(1) if literal else variables.get("id")
        found = self._find(ident)
        if found is None:
            return None, _error(
                "Entity not found: Issue",
                "INVALID_INPUT",
                userPresentableMessage="Could not find referenced Issue.",
            )
        return found, None

    def _commentCreate(
        self, query: str, variables: dict, caller: str
    ) -> tuple[dict | None, dict | None]:
        args = variables.get("input")
        if not isinstance(args, dict) or not args.get("body"):
            return None, _error("Argument Validation Error", "INVALID_INPUT")
        if self._find(args.get("issueId")) is None:
            return None, _error("Entity not found: Issue", "INVALID_INPUT")
        with self.lock:
            comment = {
                "id": str(uuid.UUID(int=len(self.comments) + 1)),
                "body": str(args["body"]),
            }
            self.comments.append(comment)
        url = f"https://linear.app/{self.url_key}/issue/{ISSUE}#comment-{comment['id'][:8]}"
        return {"success": True, "comment": {**comment, "url": url}}, None


class _LinearHandler(_UpstreamHandler):
    def _serve(self) -> None:
        owner: LinearApi = self.server.owner
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            body = _read_chunked(self.rfile)
        headers: dict = {}
        for name, value in self.headers.items():
            headers.setdefault(name.lower(), []).append(value)
        owner.record(Record(self.command, self.path, headers, body))
        status, doc = owner.respond(self.command, self.path, headers, body)
        payload = b"" if self.command == "HEAD" else json.dumps(doc).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = _serve


LinearApi.handler = _LinearHandler
