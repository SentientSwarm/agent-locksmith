"""Live smoke for a scripts/release-local.py output directory (AGENT-416 F-005, AGENT-425 F-008).

Checks a real run's output: the nine files in assets/, `shasum -a 256 -c
SHA256SUMS` (seven lines), release-notes.py's asset check, notes.md, each
pair's recorded verify-build result, verify-build.py on the linux-amd64 pair
(accepted for the run's revision, refused for another), and notices that are
byte-identical to third-party-notices.py run in a clean checkout of the
revision. It also checks the build recipe each binary records: built with
AWS_LC_SYS_USE_SYSTEM=0, a shared-library list inside its target's allowlist
that matches the binary itself, a native smoke whose --build-info names the
revision clean, and, on the Mac, the strip="none" build override. It never
builds anything.

Set LOCKSMITH_RELEASE_OUT to the --out directory of a finished run. The test
fails, never skips, when it is unset. Run on x86_64 Linux after
`cargo fetch --locked`:
  LOCKSMITH_RELEASE_OUT=<dir> python3 -B -m unittest tests/release_assets_live_test.py
"""

import importlib.util
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("release_notes", ROOT / "scripts/release-notes.py")
assert SPEC is not None and SPEC.loader is not None
R = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(R)
SPEC = importlib.util.spec_from_file_location("release_local", ROOT / "scripts/release-local.py")
assert SPEC is not None and SPEC.loader is not None
L = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(L)


def run(argv, cwd=ROOT, timeout=600):
    return subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False)


class ReleaseAssetsLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        out = os.environ.get("LOCKSMITH_RELEASE_OUT")
        assert out, "set LOCKSMITH_RELEASE_OUT to a finished release-local.py --out directory"
        cls.out = Path(out).expanduser().resolve()
        cls.assets = cls.out / "assets"
        assert (cls.assets / "SHA256SUMS").is_file(), f"no assets/SHA256SUMS under {cls.out}"
        cls.validation = json.loads((cls.assets / "validation.json").read_text())
        cls.revision = cls.validation["source"]["revision"]
        cls.version = cls.validation["source"]["version"]

    def test_nine_files_and_seven_checksums_that_pass(self):
        self.assertEqual({p.name for p in self.assets.iterdir()}, R.EXPECTED)
        self.assertEqual(len(R.EXPECTED), 9)
        lines = (self.assets / "SHA256SUMS").read_text().splitlines()
        self.assertEqual([line.split("  ", 1)[1] for line in lines], R.LISTED)
        tool = ["shasum", "-a", "256"] if shutil.which("shasum") else ["sha256sum"]
        res = run([*tool, "-c", "SHA256SUMS"], cwd=self.assets)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(res.stdout.count(": OK"), 7, res.stdout)

    def test_release_notes_accepts_the_set_and_the_notes_name_the_notices(self):
        R.check_assets(self.assets, self.version, self.revision)
        self.assertIn("THIRD-PARTY-NOTICES.txt", (self.out / "notes.md").read_text())

    def test_validation_records_the_notices_and_every_pairs_verify(self):
        record = self.validation["third_party_notices"]
        self.assertEqual(set(record), {"file", "sha256", "revision", "targets", "crate_count", "generator"})
        self.assertEqual((record["file"], record["revision"]), (R.NOTICES, self.revision))
        self.assertGreater(record["crate_count"], 200)
        self.assertEqual(set(self.validation["assets"]), set(R.BINARIES))
        for name, entry in self.validation["assets"].items():
            with self.subTest(name=name):
                self.assertIs(entry["verify"]["accepted"], True)
                self.assertIs(entry["verify"]["wrong_revision_refused"], True)

    def test_every_binary_records_the_recipe_and_links_only_its_allowlist(self):
        for name, entry in self.validation["assets"].items():
            with self.subTest(name=name):
                command = entry["build"]["command"]
                self.assertIn("AWS_LC_SYS_USE_SYSTEM=0", command)
                target, = [t for t in L.TARGETS if t.triple == entry["target"]]
                allowed = L.LINKAGE_ALLOWLIST[target.triple]
                recorded = entry["build"]["shared_libraries"]
                self.assertTrue(recorded, "no shared libraries recorded")
                self.assertLessEqual(set(recorded), allowed)
                self.assertEqual(L.C.shared_libraries(self.assets / name), recorded)
                self.assertEqual(L.check_linkage(self.assets / name, target), recorded)
                self.assertEqual(entry["revision"], self.revision)
                if entry["target"].endswith("-apple-darwin"):
                    self.assertIn('profile.release.build-override.strip="none"', command)
                    self.assertEqual(entry["build_platform"], "Darwin arm64")

    def test_every_pair_smoked_and_reports_the_revision_clean(self):
        for name, entry in self.validation["assets"].items():
            with self.subTest(name=name):
                result = entry["smoke"]["result"]
                self.assertTrue(result["checks"])
                for check, value in result["checks"].items():
                    if check != "cleanup":
                        self.assertIs(value, True, check)
                self.assertEqual(result["checks"]["cleanup"]["exit"], 0)
                for binary, info in result["build_info"].items():
                    self.assertEqual(info["build"], {"revision": self.revision, "source_state": "clean"}, binary)
                    self.assertEqual(info["version"], self.version, binary)
                if entry["target"].endswith("-apple-darwin"):
                    self.assertEqual((entry["smoke"]["method"], result["native"]), ("native", True))

    @unittest.skipUnless((platform.system(), platform.machine()) == ("Linux", "x86_64"),
                         "the linux-amd64 pair runs only on x86_64 Linux")
    def test_verify_build_accepts_the_revision_and_refuses_another(self):
        args = [sys.executable, "-B", str(ROOT / "scripts/verify-build.py"),
                "--cli", str(self.assets / "locksmith-linux-amd64"),
                "--daemon", str(self.assets / "locksmithd-linux-amd64"),
                "--checksums", str(self.assets / "SHA256SUMS"), "--expected-version", self.version]
        good = run([*args, "--expected-revision", self.revision])
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertIs(json.loads(good.stdout)["verified"], True)
        other = run(["git", "rev-parse", f"{self.revision}~1"]).stdout.strip()
        bad = run([*args, "--expected-revision", other])
        self.assertNotEqual(bad.returncode, 0)
        self.assertEqual(json.loads(bad.stderr)["error"], "identity_mismatch")

    def test_notices_match_a_clean_checkout_of_the_revision(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp) / "src"
            added = run(["git", "worktree", "add", "-q", "--detach", str(tree), self.revision])
            self.assertEqual(added.returncode, 0, added.stderr)
            try:
                made = run([sys.executable, "-B", str(tree / "scripts/third-party-notices.py"),
                            "--out", str(Path(tmp) / R.NOTICES)], cwd=tree, timeout=1200)
                self.assertEqual(made.returncode, 0, made.stderr)
                self.assertEqual((Path(tmp) / R.NOTICES).read_bytes(), (self.assets / R.NOTICES).read_bytes())
            finally:
                run(["git", "worktree", "remove", "--force", str(tree)])


if __name__ == "__main__":
    unittest.main()
