"""Apache-2.0 section 4(b) notices in the vendored rmcp SDK (AGENT-416 F-004).

The four files that ownership.patch changes start with one notice line, and no other
vendored file has it. The provenance check must still pass with the notices in place.

Run: python3 -B -m unittest tests/vendor_notice_test.py
"""

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "crates" / "mcp-transport" / "vendor"
NOTICE = "// Modified by the agent-locksmith contributors: "
POINTER = " See crates/mcp-transport/vendor/README.md and ownership.patch."
MODIFIED = {
    "src/service.rs",
    "src/transport/worker.rs",
    "src/transport/streamable_http_server/session.rs",
    "src/transport/streamable_http_server/tower.rs",
}


class VendorNotices(unittest.TestCase):
    def test_modified_files_start_with_one_notice(self):
        for name in sorted(MODIFIED):
            text = (VENDOR / "rmcp" / name).read_text()
            first = text.split("\n", 1)[0]
            self.assertTrue(first.startswith(NOTICE), name)
            self.assertTrue(first.endswith(POINTER), name)
            self.assertEqual(text.count("Modified by the agent-locksmith contributors"), 1, name)

    def test_no_other_vendored_file_has_a_notice(self):
        for path in sorted((VENDOR / "rmcp").rglob("*")):
            if not path.is_file() or str(path.relative_to(VENDOR / "rmcp")) in MODIFIED:
                continue
            text = path.read_bytes().decode("utf-8", "replace")
            self.assertNotIn("Modified by the agent-locksmith contributors", text, str(path))

    def test_patch_carries_the_notices(self):
        patch = (VENDOR / "ownership.patch").read_text()
        self.assertEqual(patch.count("\n+" + NOTICE), len(MODIFIED))

    def test_readme_explains_the_notices(self):
        readme = (VENDOR / "README.md").read_text()
        self.assertIn("Apache-2.0 section 4(b)", readme)

    def test_provenance_check_passes(self):
        done = subprocess.run(
            [sys.executable, "-B", str(VENDOR / "check.py")], capture_output=True, text=True, timeout=120
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("four authored files, reversible patch verified", done.stdout)


if __name__ == "__main__":
    unittest.main()
