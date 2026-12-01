"""docs/development/dependency-licenses.md stays true to the repo (AGENT-416, D-002).

Runs every `sh` fence the page shows from the repo root (the notices write goes to
a temp dir), proves the two documented failure exit codes with a changed policy
and an empty overrides file, and checks the release page and links name the page.

Run: python3 -B -m unittest tests/dependency_licenses_doc_test.py
"""

import json
import os
import re
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "docs" / "development" / "dependency-licenses.md"
DENY = Path.home() / ".cache/locksmith-tools/cargo-deny-0.21.0/bin/cargo-deny"


def env():
    e = dict(os.environ)
    e["PATH"] = f"{Path.home() / '.cargo' / 'bin'}:{e['PATH']}"
    return e


class Page(unittest.TestCase):
    def setUp(self):
        self.text = PAGE.read_text()

    def test_every_shown_command_runs(self):
        blocks = re.findall(r"```sh\n(.*?)```", self.text, flags=re.S)
        self.assertGreaterEqual(len(blocks), 5)
        with tempfile.TemporaryDirectory() as tmp:
            for block in blocks:
                script = block.replace("/tmp/", f"{tmp}/")
                r = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", script],
                    cwd=ROOT, env=env(), capture_output=True, text=True, timeout=1500,
                )
                self.assertEqual(r.returncode, 0, f"{script}\n{r.stdout}\n{r.stderr}")

    def test_license_failure_exits_4(self):
        deny = tomllib.loads((ROOT / "deny.toml").read_text())
        self.assertIn("exits 4", self.text)
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "deny.toml"
            text = (ROOT / "deny.toml").read_text().replace('  "Unicode-3.0",\n', "")
            self.assertNotEqual(text, (ROOT / "deny.toml").read_text())
            cfg.write_text(text)
            r = subprocess.run(
                [str(DENY), "--locked", "--config", str(cfg), "check", "licenses"],
                cwd=ROOT, env=env(), capture_output=True, text=True, timeout=600,
            )
            self.assertEqual(r.returncode, 4, r.stderr[-500:])
            self.assertIn("failed to satisfy license requirements", r.stderr)
        self.assertIn("Unicode-3.0", deny["licenses"]["allow"])

    def test_missing_override_exits_1(self):
        self.assertIn("no license file in its package and no override", self.text)
        with tempfile.TemporaryDirectory() as tmp:
            ov = Path(tmp) / "overrides.json"
            data = json.loads((ROOT / "licenses/overrides.json").read_text())
            del data["crates"]["asn1-rs-impl"]
            ov.write_text(json.dumps(data))
            r = subprocess.run(
                ["python3", "-B", "scripts/third-party-notices.py", "--check", "--overrides", str(ov)],
                cwd=ROOT, env=env(), capture_output=True, text=True, timeout=600,
            )
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn("no license file in its package and no override", r.stderr)

    def test_release_steps_and_links(self):
        branching = (ROOT / "docs/development/branching.md").read_text()
        for needle in ("nine files", "THIRD-PARTY-NOTICES.txt", "seven-line", "does not produce the notices"):
            self.assertIn(needle, branching)
        self.assertNotIn("the six binaries `locksmith-SUFFIX` and `locksmithd-SUFFIX`, `SHA256SUMS` and", branching)
        self.assertIn("dependency-licenses.md", (ROOT / "docs/development/local-ci.md").read_text())
        self.assertIn("development/dependency-licenses.md", (ROOT / "docs/README.md").read_text())


if __name__ == "__main__":
    unittest.main()
