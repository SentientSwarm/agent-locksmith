"""The transport crate's own lock carries patched rustls and url (AGENT-425 F-003).

Its rustls dev-dependency is a floor, not an exact pin, and its lock resolves rustls and url
at the versions the root lock holds.

Run: python3 -B -m unittest tests/transport_lock_floor_test.py
"""

import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRATE = ROOT / "crates" / "mcp-transport"
FLOORS = {"rustls": (0, 23, 46), "url": (2, 5, 9)}


def version(text: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.match(r"[=^~>< ]*(\d+(?:\.\d+)*)", text).group(1).split("."))


def locked(lock: Path, name: str) -> tuple[int, ...]:
    pkgs = [p for p in tomllib.loads(lock.read_text())["package"] if p["name"] == name]
    assert len(pkgs) == 1, f"{lock}: expected one {name}, found {len(pkgs)}"
    return version(pkgs[0]["version"])


class TransportLockFloor(unittest.TestCase):
    def test_rustls_dev_dependency_is_a_floor(self):
        req = tomllib.loads((CRATE / "Cargo.toml").read_text())["dev-dependencies"]["rustls"]["version"]
        self.assertFalse(req.strip().startswith("="), f"rustls is pinned exactly: {req}")
        self.assertGreaterEqual(version(req), FLOORS["rustls"])

    def test_transport_lock_is_at_or_above_the_floors(self):
        for name, floor in FLOORS.items():
            self.assertGreaterEqual(locked(CRATE / "Cargo.lock", name), floor, name)

    def test_transport_lock_matches_root_lock(self):
        for name in FLOORS:
            self.assertEqual(locked(CRATE / "Cargo.lock", name), locked(ROOT / "Cargo.lock", name), name)


if __name__ == "__main__":
    unittest.main()
