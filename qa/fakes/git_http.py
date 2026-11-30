"""A local git smart-HTTP server for the GitHub service skill's git example.

`GitHttp` serves one bare repository, `example-org/demo.git`, on 127.0.0.1
through `git http-backend` (the CGI program that ships with git), so a real
`git clone` or `git ls-remote` can run through a Locksmith git route. The
repository has one commit on `main` with a README.

It records every request (it is an `agt_upstream.Upstream`, so `count()` and
`records` work). Records stay in memory and never reach evidence: they hold
the Authorization header Locksmith injects.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from fakes.agt_upstream import Record, Upstream, _read_chunked, _UpstreamHandler

OWNER = "example-org"
REPO = "demo"
README = "# demo\n\nA fixture repository for the GitHub service skill.\n"


def _git(*args: str, cwd: Path | None = None) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(cwd or "/"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Example",
        "GIT_AUTHOR_EMAIL": "dev@example.com",
        "GIT_COMMITTER_NAME": "Example",
        "GIT_COMMITTER_EMAIL": "dev@example.com",
        "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
        "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
    }
    out = subprocess.run(
        ["git", *args], cwd=cwd, env=env, check=True, capture_output=True, text=True
    )
    return out.stdout.strip()


def _backend() -> str:
    exec_path = subprocess.run(
        ["git", "--exec-path"], check=True, capture_output=True, text=True
    ).stdout.strip()
    return str(Path(exec_path) / "git-http-backend")


class _GitHandler(_UpstreamHandler):
    def _serve(self) -> None:
        owner: GitHttp = self.server.owner
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            body = _read_chunked(self.rfile)
        else:
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
        headers: dict = {}
        for name, value in self.headers.items():
            headers.setdefault(name.lower(), []).append(value)
        owner.record(Record(self.command, self.path, headers, body))
        url = urlsplit(self.path)
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GIT_PROJECT_ROOT": str(owner.root),
            "GIT_HTTP_EXPORT_ALL": "1",
            "GIT_CONFIG_NOSYSTEM": "1",
            "HOME": str(owner.root),
            "REQUEST_METHOD": self.command,
            "PATH_INFO": url.path,
            "QUERY_STRING": url.query,
            "CONTENT_TYPE": self.headers.get("Content-Type", ""),
            "CONTENT_LENGTH": str(len(body)),
            "REMOTE_ADDR": "127.0.0.1",
        }
        if self.headers.get("Content-Encoding"):
            env["HTTP_CONTENT_ENCODING"] = self.headers["Content-Encoding"]
        if self.headers.get("Git-Protocol"):
            env["GIT_PROTOCOL"] = self.headers["Git-Protocol"]
        proc = subprocess.run(
            [owner.backend],
            check=False,
            input=body,
            env=env,
            capture_output=True,
            timeout=30,
        )
        head, sep, payload = proc.stdout.partition(b"\r\n\r\n")
        if not sep:
            head, sep, payload = proc.stdout.partition(b"\n\n")
        status, out_headers = 200, []
        for line in head.decode("latin-1").splitlines():
            name, _, value = line.partition(":")
            if name.lower() == "status":
                status = int(value.split()[0])
            elif name:
                out_headers.append((name, value.strip()))
        try:
            self.send_response(status)
            for name, value in out_headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    do_GET = do_POST = _serve


class GitHttp(Upstream):
    """Recording git smart-HTTP server for `example-org/demo.git` (module docstring)."""

    handler = _GitHandler

    def __init__(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="git-http-"))
        self.backend = _backend()
        work = self.root / "work"
        work.mkdir()
        _git("init", "-q", "-b", "main", cwd=work)
        (work / "README.md").write_text(README)
        _git("add", "README.md", cwd=work)
        _git("commit", "-q", "-m", "Initial commit", cwd=work)
        self.head = _git("rev-parse", "HEAD", cwd=work)
        bare = self.root / OWNER / f"{REPO}.git"
        bare.parent.mkdir()
        _git("clone", "-q", "--bare", str(work), str(bare))
        shutil.rmtree(work)
        super().__init__(None)

    def close(self) -> None:
        super().close()
        shutil.rmtree(self.root, ignore_errors=True)
