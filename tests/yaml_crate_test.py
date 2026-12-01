"""The YAML crate is serde_norway, not the unmaintained serde_yaml (AGENT-425 F-004).

Cargo.toml renames the package so every `serde_yaml::` path in the code is unchanged, and
the lock holds no unsafe-libyaml. Pipelock output stability is
tests/egress_policy_test.rs::pipelock_render_is_stable_across_the_yaml_crate.

Run: python3 -B -m unittest tests/yaml_crate_test.py
"""

import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def packages(lock: Path) -> set[str]:
    return {p["name"] for p in tomllib.loads(lock.read_text())["package"]}


class YamlCrate(unittest.TestCase):
    def test_serde_yaml_is_renamed_serde_norway(self):
        dep = tomllib.loads((ROOT / "Cargo.toml").read_text())["dependencies"]["serde_yaml"]
        self.assertEqual(dep.get("package"), "serde_norway")

    def test_lock_has_no_unsafe_libyaml_or_serde_yaml(self):
        names = packages(ROOT / "Cargo.lock")
        self.assertNotIn("unsafe-libyaml", names)
        self.assertNotIn("serde_yaml", names)
        self.assertIn("serde_norway", names)

    def test_transport_lock_has_no_unsafe_libyaml(self):
        self.assertNotIn("unsafe-libyaml", packages(ROOT / "crates" / "mcp-transport" / "Cargo.lock"))


if __name__ == "__main__":
    unittest.main()
