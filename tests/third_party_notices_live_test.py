"""Live smoke for scripts/third-party-notices.py at this checkout (AGENT-416 F-002).

Runs the real script against the real Cargo.lock and the local cargo registry
cache (run `cargo fetch --locked` first). Needs cargo +1.94.0; it fails, never
skips, when cargo is missing. The offline fixture tests are in
third_party_notices_test.py.
Run: python3 -B -m unittest tests/third_party_notices_live_test.py
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "third-party-notices.py"
TARGETS = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "aarch64-apple-darwin")
CARGO_HOME = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))


def run_script(*args):
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPT), *args], capture_output=True, timeout=300, cwd=ROOT
    )


def registry_dir(name, version):
    found = sorted((CARGO_HOME / "registry" / "src").glob(f"*/{name}-{version}"))
    assert found, f"{name}-{version} is not in the cargo registry cache (cargo fetch --locked)"
    return found[0]


def locked_versions(name):
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text())
    return sorted(p["version"] for p in lock["package"] if p["name"] == name and "source" in p)


class LiveNoticesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.out = Path(cls._tmp.name) / "THIRD-PARTY-NOTICES.txt"
        res = run_script("--out", str(cls.out))
        assert res.returncode == 0, res.stderr.decode()
        cls.summary = json.loads(res.stdout)
        cls.data = cls.out.read_bytes()

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_every_crate_cargo_tree_lists_has_a_section(self):
        sections = {
            (m.group(1).decode(), m.group(2).decode())
            for m in re.finditer(rb"^={78}\n(\S+) (\S+)\nLicense:", self.data, re.M)
        }
        self.assertEqual(self.summary["crate_count"], len(sections))
        listed = set()
        for triple in TARGETS:
            tree = subprocess.run(
                ["cargo", "+1.94.0", "tree", "--locked", "--offline", "-e", "normal", "--target", triple,
                 "--prefix", "none", "-p", "agent-locksmith"],
                capture_output=True, text=True, check=True, timeout=300, cwd=ROOT,
            ).stdout
            for line in tree.splitlines():
                m = re.match(r"(\S+) v(\S+)", line)
                if m and m.group(1) != "agent-locksmith":
                    listed.add((m.group(1), m.group(2)))
        self.assertGreaterEqual(len(listed), 200)
        self.assertEqual(sorted(listed - sections), [])

    def test_named_license_files_appear_verbatim(self):
        for name, fname in (
            ("aws-lc-sys", "LICENSE"), ("ring", "LICENSE-BoringSSL"), ("matchit", "LICENSE.httprouter"),
            ("unicode-ident", "LICENSE-UNICODE"), ("webpki-roots", "LICENSE"),
        ):
            versions = locked_versions(name)
            self.assertTrue(versions, name)
            for version in versions:
                data = (registry_dir(name, version) / fname).read_bytes()
                self.assertIn(f"--- {name}-{version}/{fname} ---".encode(), self.data)
                self.assertIn(data, self.data, f"{name}-{version}/{fname}")
        aws = (registry_dir("aws-lc-sys", locked_versions("aws-lc-sys")[0]) / "LICENSE").read_bytes()
        self.assertIn(b"OpenSSL", aws)
        self.assertIn(b"BoringSSL", aws)

    def test_rmcp_license_is_the_vendored_file(self):
        license_file = ROOT / "crates/mcp-transport/vendor/rmcp/LICENSE"
        self.assertIn(license_file.read_bytes(), self.data)
        self.assertEqual(
            hashlib.sha256(license_file.read_bytes()).hexdigest(),
            "0382b0057770ca05e9c350a50aa3b1c1fea84da0bc81d723bf00b9aa841be58a",
        )
        self.assertIn(b"crates/mcp-transport/vendor/ownership.patch", self.data)

    def test_nested_and_reuse_license_files_and_the_standard_library_report(self):
        # ring's root LICENSE points at its once_cell polyfill's own license files.
        self.assertRegex(self.data, rb"--- ring-[0-9.]+/src/polyfill/once_cell/LICENSE-MIT ---")
        # crc-catalog keeps its texts under LICENSES/, with the original copyright line.
        self.assertRegex(self.data, rb"--- crc-catalog-[0-9.]+/LICENSES/MIT.txt ---\nMIT License\n\nCopyright \(c\) 2019 Akhil Velagapudi")
        # core's Unicode tables, from the toolchain's library copyright report, and the text it names.
        self.assertIn(b"1991-2024 Unicode, Inc", self.data)
        self.assertIn(b"--- Rust standard library: licenses/Unicode-3.0.txt (the toolchain's license template", self.data)

    def test_no_placeholders_and_a_second_run_is_byte_identical(self):
        # Only the toolchain's labelled license templates may carry placeholders.
        sections = self.data.split(b"\n--- ")
        for section in sections:
            if b"the toolchain's license template" in section.split(b"\n", 1)[0]:
                continue
            for placeholder in (b"<copyright holders>", b"<year>"):
                self.assertNotIn(placeholder, section)
        again = Path(self._tmp.name) / "again.txt"
        self.assertEqual(run_script("--out", str(again)).returncode, 0)
        self.assertEqual(again.read_bytes(), self.data)

    def test_header_names_the_checkout_revision(self):
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True, cwd=ROOT
        ).stdout.strip()
        self.assertIn(f", revision {head}\n".encode(), self.data.split(b"\n\n")[0])
        self.assertEqual(self.summary["revision"], head)

    def test_missing_override_refuses_naming_the_crate(self):
        overrides = json.loads((ROOT / "licenses" / "overrides.json").read_text())
        del overrides["crates"]["asn1-rs-impl"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "overrides.json"
            path.write_text(json.dumps(overrides))
            res = run_script("--check", "--overrides", str(path))
        self.assertEqual(res.returncode, 1)
        self.assertIn(b"asn1-rs-impl", res.stderr)
        self.assertEqual(res.stdout, b"")

    def test_stale_override_refuses(self):
        overrides = json.loads((ROOT / "licenses" / "overrides.json").read_text())
        overrides["crates"]["not-a-shipped-crate"] = {"repo_license": True}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "overrides.json"
            path.write_text(json.dumps(overrides))
            res = run_script("--check", "--overrides", str(path))
        self.assertEqual(res.returncode, 1)
        self.assertIn(b"not-a-shipped-crate", res.stderr)


if __name__ == "__main__":
    unittest.main()
