"""The bounded MCP transport crate takes tokio as a floor, not an exact pin (AGENT-425 F-002).

An exact `=` pin froze the transport's evidence set and blocked security updates. The
manifest must carry a floor of at least 1.53.3, and both locks (the root's and the
transport crate's own) must resolve tokio at or above it.

Run: python3 -B -m unittest tests/transport_tokio_floor_test.py
"""

import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRATE = ROOT / "crates" / "mcp-transport"
FLOOR = (1, 53, 3)


def version(text: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.match(r"[=^~>< ]*(\d+(?:\.\d+)*)", text).group(1).split("."))


def locked_tokio(lock: Path) -> tuple[int, ...]:
    pkgs = [p for p in tomllib.loads(lock.read_text())["package"] if p["name"] == "tokio"]
    assert len(pkgs) == 1, f"{lock}: expected one tokio, found {len(pkgs)}"
    return version(pkgs[0]["version"])


class TransportTokioFloor(unittest.TestCase):
    def test_manifest_requirement_is_a_floor_not_an_exact_pin(self):
        req = tomllib.loads((CRATE / "Cargo.toml").read_text())["dependencies"]["tokio"]["version"]
        self.assertFalse(req.strip().startswith("="), f"tokio is pinned exactly: {req}")
        self.assertGreaterEqual(version(req), FLOOR)

    def test_both_locks_resolve_tokio_at_or_above_the_floor(self):
        for lock in (ROOT / "Cargo.lock", CRATE / "Cargo.lock"):
            self.assertGreaterEqual(locked_tokio(lock), FLOOR, str(lock))

    def test_docs_do_not_list_tokio_as_a_pin(self):
        for path in [*(ROOT / "docs").rglob("*.md"), CRATE / "README.md"]:
            text = path.read_text()
            self.assertIsNone(re.search(r"Tokio\s*1\.50|tokio[^\n]{0,20}1\.50", text), str(path))


if __name__ == "__main__":
    unittest.main()
