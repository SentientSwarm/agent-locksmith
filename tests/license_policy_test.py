"""License policy contract (AGENT-416, ADR-0008).

Structure checks read deny.toml and Cargo.toml. The cargo-deny checks run the pinned
0.21.0 from its versioned root (or $CARGO_DENY) against the real lockfile, offline.
A missing tool fails the test; it never skips.

Run: python3 -B -m unittest tests/license_policy_test.py
"""

import os
import re
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PINNED = "0.21.0"
ALLOWED = {
    "MIT", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-2-Clause", "BSD-3-Clause",
    "ISC", "Unicode-3.0", "Zlib", "CC0-1.0", "Unlicense", "MIT-0", "CDLA-Permissive-2.0",
    "BSL-1.0",
}
TARGETS = {"x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "aarch64-apple-darwin"}


def cargo_deny() -> Path:
    env = os.environ.get("CARGO_DENY")
    if env:
        return Path(env)
    tools = os.environ.get("LOCKSMITH_TOOLS_ROOT") or str(Path.home() / ".cache" / "locksmith-tools")
    return Path(tools) / f"cargo-deny-{PINNED}" / "bin" / "cargo-deny"


class PolicyFile(unittest.TestCase):
    def setUp(self):
        self.deny = tomllib.loads((ROOT / "deny.toml").read_text())

    def test_allow_list_is_the_thirteen_permissive_licenses(self):
        self.assertEqual(set(self.deny["licenses"]["allow"]), ALLOWED)
        self.assertEqual(len(self.deny["licenses"]["allow"]), len(ALLOWED))

    def test_no_copyleft_family_is_allowed(self):
        for lic in self.deny["licenses"]["allow"]:
            self.assertIsNone(re.search(r"GPL|MPL|EPL|CDDL|OSL|EUPL", lic), lic)

    def test_graph_is_the_three_release_targets(self):
        self.assertEqual(set(self.deny["graph"]["targets"]), TARGETS)

    def test_bans_and_sources(self):
        bans = self.deny["bans"]
        self.assertEqual(bans["multiple-versions"], "allow")
        self.assertEqual(bans["wildcards"], "deny")
        self.assertIs(bans["allow-wildcard-paths"], True)
        self.assertEqual(self.deny["sources"]["unknown-registry"], "deny")
        self.assertEqual(self.deny["sources"]["unknown-git"], "deny")

    def test_no_advisory_gate(self):
        self.assertNotIn("advisories", self.deny)

    def test_root_package_is_private(self):
        cargo = tomllib.loads((ROOT / "Cargo.toml").read_text())
        self.assertIs(cargo["package"]["publish"], False)


class CargoDeny(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tool = cargo_deny()
        if not cls.tool.is_file():
            raise AssertionError(
                f"cargo-deny {PINNED} not found at {cls.tool}; install it with "
                f"`cargo +1.94.0 install --locked --root <root>/cargo-deny-{PINNED} cargo-deny@{PINNED}`"
            )
        out = subprocess.run([str(cls.tool), "--version"], capture_output=True, text=True, timeout=30)
        assert out.stdout.strip() == f"cargo-deny {PINNED}", out.stdout

    def run_deny(self, config, *checks):
        cmd = [str(self.tool), "--locked"]
        if config:
            cmd += ["--config", str(config)]
        cmd += ["check", *checks]
        return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=300)

    def policy_without(self, tmp, drop):
        text = (ROOT / "deny.toml").read_text()
        kept = [line for line in text.splitlines() if drop not in line]
        self.assertLess(len(kept), len(text.splitlines()))
        path = Path(tmp) / "deny.toml"
        path.write_text("\n".join(kept) + "\n")
        return path

    def test_policy_passes_at_this_commit(self):
        run = self.run_deny(None, "licenses", "bans", "sources")
        out = run.stdout + run.stderr
        self.assertEqual(run.returncode, 0, out)
        for word in ("bans ok", "licenses ok", "sources ok"):
            self.assertIn(word, out)

    def test_removing_unicode_names_the_icu_crates(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = self.run_deny(self.policy_without(tmp, '"Unicode-3.0"'), "licenses")
        out = run.stdout + run.stderr
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("rejected", out)
        self.assertIn("icu_normalizer", out)
        self.assertIn("unicode-ident", out)

    def test_removing_cdla_names_webpki_roots(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = self.run_deny(self.policy_without(tmp, '"CDLA-Permissive-2.0"'), "licenses")
        out = run.stdout + run.stderr
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("rejected", out)
        self.assertIn("webpki-roots", out)

    def test_dropping_path_wildcards_names_the_transport_crate(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = self.run_deny(self.policy_without(tmp, "allow-wildcard-paths"), "bans")
        out = run.stdout + run.stderr
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("error[wildcard]", out)
        self.assertIn("locksmith-mcp-transport", out)


if __name__ == "__main__":
    unittest.main()
