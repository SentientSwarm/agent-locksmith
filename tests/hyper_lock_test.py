"""pin-utils is out of the dependency graph (AGENT-425 F-006).

hyper 1.13 no longer depends on it, so the root lock holds hyper at 1.13 or newer and no
pin-utils package.

Run: python3 -B -m unittest tests/hyper_lock_test.py
"""

import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def packages(lock: Path) -> dict[str, str]:
    return {p["name"]: p["version"] for p in tomllib.loads(lock.read_text())["package"]}


class HyperLock(unittest.TestCase):
    def test_hyper_is_1_13_or_newer(self):
        major, minor, *_ = packages(ROOT / "Cargo.lock")["hyper"].split(".")
        self.assertGreaterEqual((int(major), int(minor)), (1, 13))

    def test_no_pin_utils_in_root_lock(self):
        self.assertNotIn("pin-utils", packages(ROOT / "Cargo.lock"))


if __name__ == "__main__":
    unittest.main()
