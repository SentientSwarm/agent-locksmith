"""Operator docs say what ships (AGENT-416, D-003).

Checks that the install guide, README and CHANGELOG name THIRD-PARTY-NOTICES.txt,
that CHANGELOG has a 3.0.1 section above 3.0.0 saying nine files, and that the
install guide's download commands work against a locally served asset set.
The served set comes from LOCKSMITH_RELEASE_OUT (a release-local output dir);
without it the download test is skipped, the text tests still run.

Run: python3 -B -m unittest tests/operator_notices_docs_test.py
"""

import os
import re
import subprocess
import tempfile
import threading
import unittest
from functools import partial
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NOTICES = "THIRD-PARTY-NOTICES.txt"


class Text(unittest.TestCase):
    def test_install_guide_names_notices(self):
        t = (ROOT / "docs/guide/01-install.md").read_text()
        self.assertIn(NOTICES, t)
        self.assertLess(t.index(NOTICES), t.index("```sh"))

    def test_readme_license_section(self):
        t = (ROOT / "README.md").read_text()
        section = t[t.index("## License"):]
        self.assertIn("MIT — see [LICENSE](LICENSE).", section)
        self.assertIn(NOTICES, section)
        self.assertIn("crates/mcp-transport/vendor/rmcp", section)
        self.assertIn("Apache-2.0", section)
        self.assertTrue((ROOT / "crates/mcp-transport/vendor/rmcp").is_dir())

    def test_changelog_301_section(self):
        t = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(t.index("\n## 3.0.1\n"), t.index("\n## 3.0.0\n"))
        body = re.search(r"\n## 3\.0\.1\n(.*?)\n## 3\.0\.0\n", t, re.S).group(1)
        self.assertIn("### Added", body)
        for word in (NOTICES, "deny.toml", "cargo deny", "nine files"):
            self.assertIn(word, body)
        self.assertNotRegex(body, r"RUSTSEC|CVE-")

    def test_changelog_300_unchanged(self):
        t = (ROOT / "CHANGELOG.md").read_text()
        self.assertNotIn(NOTICES, t[t.index("\n## 3.0.0\n"):])


class Download(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("LOCKSMITH_RELEASE_OUT"), "needs LOCKSMITH_RELEASE_OUT")
    def test_shown_commands_work(self):
        assets = Path(os.environ["LOCKSMITH_RELEASE_OUT"]) / "assets"
        quiet = type("H", (SimpleHTTPRequestHandler,), {"log_message": lambda *a: None})
        srv = HTTPServer(("127.0.0.1", 0), partial(quiet, directory=str(assets)))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            guide = (ROOT / "docs/guide/01-install.md").read_text()
            block = re.search(r"```sh\n(platform=.*?)```", guide, re.S).group(1)
            block = block.replace(
                "url=https://github.com/SentientSwarm/agent-locksmith/releases/latest/download",
                f"url=http://127.0.0.1:{srv.server_port}",
            ).replace("mkdir -p ~/bin && cd ~/bin", 'cd "$HOME/bin" && true')
            with tempfile.TemporaryDirectory() as home:
                (Path(home) / "bin").mkdir()
                r = subprocess.run(
                    ["bash", "-ec", block],
                    env={**os.environ, "HOME": home},
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("locksmith-linux-amd64: OK", r.stdout)
                self.assertTrue((Path(home) / "bin/locksmithd").stat().st_mode & 0o111)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
