"""ADR-0008 stays true to the repo (AGENT-416, D-001).

Reads docs/adr/0008-dependency-license-policy.md: it names every license in
deny.toml, carries no advisory ids, and each `sh` command it
shows runs and exits 0 from the repo root (the notices write goes to a temp dir).

Run: python3 -B -m unittest tests/adr_license_test.py
"""

import os
import re
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ADR = ROOT / "docs" / "adr" / "0008-dependency-license-policy.md"
class Adr(unittest.TestCase):
    def setUp(self):
        self.text = ADR.read_text()

    def test_header_matches_adr_format(self):
        self.assertRegex(self.text, r"(?m)^# ADR-0008: ")
        self.assertRegex(self.text, r"(?m)^Status: Accepted")
        self.assertRegex(self.text, r"(?m)^Date: \d{4}-\d{2}-\d{2}")
        for h in ("Context", "Decision", "Consequences"):
            self.assertRegex(self.text, rf"(?m)^## {h}$")

    def test_names_every_allowed_license(self):
        allow = tomllib.loads((ROOT / "deny.toml").read_text())["licenses"]["allow"]
        self.assertEqual(len(allow), 13)
        for lic in allow:
            self.assertIn(lic.split(" WITH ")[0], self.text, lic)

    def test_no_advisory_ids(self):
        # Private-name checks for docs/ live in qa/tests/test_docs_lint.py (terms file
        # outside the repo); this only keeps advisory ids out of the ADR.
        self.assertNotIn("RUSTSEC-", self.text.upper())

    def test_every_shown_command_runs(self):
        blocks = re.findall(r"```sh\n(.*?)```", self.text, flags=re.S)
        self.assertGreaterEqual(len(blocks), 3)
        env = dict(os.environ)
        env["PATH"] = f"{Path.home() / '.cargo' / 'bin'}:{env['PATH']}"
        with tempfile.TemporaryDirectory() as tmp:
            for block in blocks:
                # The write example targets /tmp; redirect it so tests don't leave files.
                script = block.replace("/tmp/", f"{tmp}/")
                r = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", script],
                    cwd=ROOT, env=env, capture_output=True, text=True, timeout=600,
                )
                self.assertEqual(r.returncode, 0, f"{script}\n{r.stdout}\n{r.stderr}")


if __name__ == "__main__":
    unittest.main()
