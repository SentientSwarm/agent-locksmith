"""rustls-pemfile is out of the dependency graph (AGENT-425 F-005).

PEM now loads through rustls-pki-types' `PemObject` and axum-server is on a release that no
longer depends on rustls-pemfile. The operator-facing error strings are pinned by
src/agent_listener.rs `pem_load_tests`.

Run: python3 -B -m unittest tests/pem_crate_test.py
"""

import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def packages(lock: Path) -> dict[str, str]:
    return {p["name"]: p["version"] for p in tomllib.loads(lock.read_text())["package"]}


class PemCrate(unittest.TestCase):
    def test_manifest_does_not_depend_on_rustls_pemfile(self):
        deps = tomllib.loads((ROOT / "Cargo.toml").read_text())["dependencies"]
        self.assertNotIn("rustls-pemfile", deps)

    def test_lock_has_no_rustls_pemfile(self):
        self.assertNotIn("rustls-pemfile", packages(ROOT / "Cargo.lock"))
        self.assertNotIn(
            "rustls-pemfile", packages(ROOT / "crates" / "mcp-transport" / "Cargo.lock")
        )

    def test_axum_server_is_0_9_or_newer(self):
        major, minor, *_ = packages(ROOT / "Cargo.lock")["axum-server"].split(".")
        self.assertGreaterEqual((int(major), int(minor)), (0, 9))

    def test_no_source_names_the_crate(self):
        pattern = re.compile(r"rustls_pemfile|rustls-pemfile")
        hits = [
            str(p.relative_to(ROOT))
            for d in ("src", "tests")
            for p in (ROOT / d).rglob("*.rs")
            if pattern.search(p.read_text())
        ]
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
