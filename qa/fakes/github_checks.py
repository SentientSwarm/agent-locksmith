"""A local GitHub checks API stub for the AGENT-412 checks-route use case.

`GithubChecks` serves synthetic JSON on 127.0.0.1 for the six GitHub REST
read endpoints on check runs and check suites (docs.github.com/en/rest/checks):

    GET /repos/{owner}/{repo}/commits/{ref}/check-runs
    GET /repos/{owner}/{repo}/commits/{ref}/check-suites
    GET /repos/{owner}/{repo}/check-runs/{id}
    GET /repos/{owner}/{repo}/check-runs/{id}/annotations
    GET /repos/{owner}/{repo}/check-suites/{id}
    GET /repos/{owner}/{repo}/check-suites/{id}/check-runs

HEAD on the same paths answers the same status with no body. Two more
answers serve the GitHub service skill (skills/locksmith-github):

- `?per_page=1` on the commit's check-runs pages them: page 1 carries a
  `Link: <...&page=2>; rel="next"` header pointing at the stub's own base URL,
  as GitHub points at api.github.com, and page 2 has no next link.
- `POST /graphql` answers `{"data":{"viewer":{"login":"example-user"}}}`.

It records every request (it is an `agt_upstream.Upstream`, so `count()` /
`last()` work) and answers anything else, including any other method, owner,
repo or commit, with 404. Records stay in memory and never reach evidence: they hold the
Authorization header Locksmith injects.

The fixture is one commit in example-org/demo with two check suites and one
check run each: an Actions run that succeeded and a third-party app's run
(a code-health check) that failed with one annotation.
"""

from __future__ import annotations

import json
import re
from urllib.parse import parse_qs, urlsplit

from fakes.agt_upstream import Record, Upstream, _UpstreamHandler

OWNER = "example-org"
REPO = "demo"
SHA = "3f1c9e0d5b7a2c4e6f8091a3b5c7d9e1f2a4b6c8"
ACTIONS_RUN = 7001
FAILING_RUN = 7002
ACTIONS_SUITE = 6001
APP_SUITE = 6002
VIEWER = "example-user"

_APPS = {
    ACTIONS_SUITE: {"id": 15368, "slug": "github-actions", "name": "GitHub Actions"},
    APP_SUITE: {"id": 990001, "slug": "example-code-health", "name": "Example Code Health"},
}
_RUNS = {
    ACTIONS_RUN: {"name": "test", "status": "completed", "conclusion": "success",
                  "suite": ACTIONS_SUITE, "summary": "All tests passed"},
    FAILING_RUN: {"name": "code-health", "status": "completed", "conclusion": "failure",
                  "suite": APP_SUITE, "summary": "1 issue found"},
}
_ANNOTATIONS = {
    FAILING_RUN: [{
        "path": "src/lib.rs",
        "start_line": 42,
        "end_line": 42,
        "annotation_level": "failure",
        "title": "Function too complex",
        "message": "parse_rules has cyclomatic complexity 31 (limit 20)",
        "raw_details": "",
    }],
    ACTIONS_RUN: [],
}


def _api(path: str) -> str:
    return f"https://api.github.com/repos/{OWNER}/{REPO}{path}"


def check_run(run_id: int) -> dict:
    run = _RUNS[run_id]
    return {
        "id": run_id,
        "head_sha": SHA,
        "name": run["name"],
        "status": run["status"],
        "conclusion": run["conclusion"],
        "url": _api(f"/check-runs/{run_id}"),
        "output": {
            "title": run["summary"],
            "summary": run["summary"],
            "annotations_count": len(_ANNOTATIONS[run_id]),
            "annotations_url": _api(f"/check-runs/{run_id}/annotations"),
        },
        "check_suite": {"id": run["suite"]},
        "app": _APPS[run["suite"]],
    }


def check_suite(suite_id: int) -> dict:
    conclusion = next(r["conclusion"] for r in _RUNS.values() if r["suite"] == suite_id)
    return {
        "id": suite_id,
        "head_sha": SHA,
        "status": "completed",
        "conclusion": conclusion,
        "url": _api(f"/check-suites/{suite_id}"),
        "app": _APPS[suite_id],
        "latest_check_runs_count": sum(1 for r in _RUNS.values() if r["suite"] == suite_id),
    }


_SEG = r"([^/]+)"
_PATHS = [
    (re.compile(rf"^/repos/{_SEG}/{_SEG}/commits/{_SEG}/check-runs$"), "commit_runs"),
    (re.compile(rf"^/repos/{_SEG}/{_SEG}/commits/{_SEG}/check-suites$"), "commit_suites"),
    (re.compile(rf"^/repos/{_SEG}/{_SEG}/check-runs/(\d+)$"), "run"),
    (re.compile(rf"^/repos/{_SEG}/{_SEG}/check-runs/(\d+)/annotations$"), "annotations"),
    (re.compile(rf"^/repos/{_SEG}/{_SEG}/check-suites/(\d+)$"), "suite"),
    (re.compile(rf"^/repos/{_SEG}/{_SEG}/check-suites/(\d+)/check-runs$"), "suite_runs"),
]


def answer(method: str, raw_path: str) -> tuple[int, object]:
    """(status, JSON document) for one request; 404 for anything off the fixture."""
    not_found = (404, {"message": "Not Found",
                       "documentation_url": "https://docs.github.com/rest"})
    if method not in ("GET", "HEAD"):
        return not_found
    path = raw_path.split("?", 1)[0]
    for pattern, kind in _PATHS:
        m = pattern.match(path)
        if not m:
            continue
        owner, repo, arg = m.groups()
        if (owner, repo) != (OWNER, REPO):
            return not_found
        if kind == "commit_runs" and arg == SHA:
            runs = [check_run(i) for i in _RUNS]
            return 200, {"total_count": len(runs), "check_runs": runs}
        if kind == "commit_suites" and arg == SHA:
            suites = [check_suite(i) for i in _APPS]
            return 200, {"total_count": len(suites), "check_suites": suites}
        if kind in ("run", "annotations") and int(arg) in _RUNS:
            rid = int(arg)
            return 200, (check_run(rid) if kind == "run" else _ANNOTATIONS[rid])
        if kind in ("suite", "suite_runs") and int(arg) in _APPS:
            sid = int(arg)
            if kind == "suite":
                return 200, check_suite(sid)
            runs = [check_run(i) for i, r in _RUNS.items() if r["suite"] == sid]
            return 200, {"total_count": len(runs), "check_runs": runs}
        return not_found
    return not_found


def respond(method: str, raw_path: str, base: str) -> tuple[int, object, dict]:
    """(status, JSON document, extra headers): `answer` plus paging and GraphQL.

    `base` is the stub's own URL, which next-page links point at.
    """
    url = urlsplit(raw_path)
    if method == "POST" and url.path == "/graphql":
        return 200, {"data": {"viewer": {"login": VIEWER}}}, {}
    status, doc = answer(method, raw_path)
    query = parse_qs(url.query)
    if status != 200 or query.get("per_page") != ["1"] or "check_runs" not in doc:
        return status, doc, {}
    page = int((query.get("page") or ["1"])[0])
    runs = doc["check_runs"]
    if not 1 <= page <= len(runs):
        return 200, {"total_count": len(runs), "check_runs": []}, {}
    links = []
    if page < len(runs):
        links.append(f'<{base}{url.path}?per_page=1&page={page + 1}>; rel="next"')
        links.append(f'<{base}{url.path}?per_page=1&page={len(runs)}>; rel="last"')
    if page > 1:
        links.append(f'<{base}{url.path}?per_page=1&page={page - 1}>; rel="prev"')
        links.append(f'<{base}{url.path}?per_page=1&page=1>; rel="first"')
    headers = {"Link": ", ".join(links)} if links else {}
    return 200, {"total_count": len(runs), "check_runs": [runs[page - 1]]}, headers


class _ChecksHandler(_UpstreamHandler):
    def _serve(self) -> None:
        owner: GithubChecks = self.server.owner
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        headers: dict = {}
        for name, value in self.headers.items():
            headers.setdefault(name.lower(), []).append(value)
        owner.record(Record(self.command, self.path, headers, body))
        status, doc, extra = respond(self.command, self.path, owner.url)
        payload = b"" if self.command == "HEAD" else json.dumps(doc).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            for name, value in extra.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = _serve


class GithubChecks(Upstream):
    """Recording GitHub checks stub (see the module docstring)."""

    handler = _ChecksHandler

    def __init__(self) -> None:
        super().__init__(None)
