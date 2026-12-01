"""Local CI enforces the license policy and the notices check (AGENT-416 F-003, ADR-0008).

Offline contract on .github/workflows/ci.yml's test job, which scripts/ci-local.py runs, plus
the install step's script run under bash against a fake HOME. No network, no real cargo.

Run: uv run --no-project --with pyyaml python3 -B -m unittest tests/license_ci_test.py
"""

import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
CI_LOCAL = (ROOT / "scripts/ci-local.py").read_text()
# The actions scripts/ci-local.py emulates (its run_job branches). A sixth would have no
# local equivalent, so ci-local would stop with "no local equivalent for step".
EMULATED = (
    "actions/checkout",
    "dtolnay/rust-toolchain",
    "astral-sh/setup-uv",
    "Swatinem/rust-cache",
    "actions/upload-artifact",
)
INSTALL = "Install pinned cargo-deny"
LICENSES = "Check dependency licenses"
NOTICES = "Check third-party notices"
AFTER = "Verify consuming-root SDK resolution"
TOOLS = "$HOME/.cache/locksmith-tools/cargo-deny-0.21.0"


def test_job_steps():
    ci = yaml.load((ROOT / ".github/workflows/ci.yml").read_text(), Loader=yaml.BaseLoader)
    return ci["jobs"]["test"]["steps"]


def names(steps):
    return [s.get("name") for s in steps]


class CiSteps(unittest.TestCase):
    def setUp(self):
        self.steps = test_job_steps()
        self.by_name = {s["name"]: s for s in self.steps if "name" in s}

    def test_three_steps_run_in_order_after_the_sdk_check(self):
        order = names(self.steps)
        i = order.index(AFTER)
        self.assertEqual(order[i + 1 : i + 4], [INSTALL, LICENSES, NOTICES])
        first_pin = next(
            n for n, s in enumerate(self.steps) if s.get("uses", "").startswith("actions/checkout") and "with" in s
        )
        self.assertLess(order.index(NOTICES), first_pin)

    def test_each_is_a_run_step_without_a_conditional(self):
        for name in (INSTALL, LICENSES, NOTICES):
            step = self.by_name[name]
            self.assertIn("run", step, name)
            self.assertNotIn("uses", step, name)
            self.assertNotIn("if", step, name)  # a skipped check is not a check
            self.assertNotIn("continue-on-error", step, name)

    def test_cargo_deny_is_pinned_in_the_install_and_the_version_check(self):
        run = self.by_name[INSTALL]["run"]
        self.assertIn("cargo install --locked --root", run)
        self.assertIn("cargo-deny@0.21.0", run)
        self.assertIn("cargo-deny 0\\.21\\.0", run)
        self.assertIn(f'tools="{TOOLS}"', run)
        self.assertEqual(re.findall(r"cargo-deny@[\w.]+", run), ["cargo-deny@0.21.0"])

    def test_commands_are_the_ones_the_docs_and_init_run(self):
        self.assertEqual(
            self.by_name[LICENSES]["run"].strip(),
            f'"{TOOLS}/bin/cargo-deny" --locked check licenses bans sources',
        )
        self.assertEqual(
            self.by_name[NOTICES]["run"].strip(), "python3 -B scripts/third-party-notices.py --check"
        )

    def test_no_action_outside_the_ones_ci_local_emulates(self):
        for step in self.steps:
            uses = step.get("uses")
            if uses:
                self.assertTrue(uses.startswith(EMULATED), uses)
        for action in EMULATED:  # the allow list above still matches ci-local
            self.assertIn(f'uses.startswith("{action}")', CI_LOCAL, action)


class InstallStep(unittest.TestCase):
    """The install step's script, run as ci-local runs it, against a fake HOME."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name) / "home"
        self.bin_dir = Path(self.tmp.name) / "bin"  # PATH: holds only what a test puts in it
        self.home.mkdir()
        self.bin_dir.mkdir()
        self.script = test_job_steps_by_name()[INSTALL]["run"]

    def fake_deny(self, version):
        path = self.home / ".cache/locksmith-tools/cargo-deny-0.21.0/bin/cargo-deny"
        path.parent.mkdir(parents=True)
        path.write_text(f'#!/bin/sh\necho "cargo-deny {version}"\n')
        path.chmod(path.stat().st_mode | stat.S_IXUSR)

    def fake_cargo(self):
        cargo = self.bin_dir / "cargo"
        cargo.write_text(f'#!/bin/sh\necho "$@" >> "{self.tmp.name}/cargo-calls"\nexit 0\n')
        cargo.chmod(0o755)

    def run_script(self):
        env = {"HOME": str(self.home), "PATH": f"{self.bin_dir}:/usr/bin:/bin"}
        return subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", self.script],
            env=env, capture_output=True, text=True, check=False,
        )

    def calls(self):
        path = Path(self.tmp.name) / "cargo-calls"
        return path.read_text().splitlines() if path.exists() else []

    def test_tool_missing_and_no_cargo_fails_with_no_skip_path(self):
        self.assertIsNone(shutil.which("cargo", path=f"{self.bin_dir}:/usr/bin:/bin"))
        done = self.run_script()
        self.assertNotEqual(done.returncode, 0)
        self.assertNotIn("skip", (done.stdout + done.stderr).lower())

    def test_tool_missing_installs_the_pinned_version_then_fails_if_it_is_not_there(self):
        self.fake_cargo()  # a cargo that "installs" nothing: the version check must still fail
        done = self.run_script()
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(len(self.calls()), 1)
        self.assertRegex(self.calls()[0], r"^install --locked --root .*cargo-deny-0\.21\.0 cargo-deny@0\.21\.0$")

    def test_present_and_pinned_does_not_call_cargo(self):
        self.fake_deny("0.21.0")
        done = self.run_script()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.calls(), [])

    def test_a_different_version_fails_and_names_the_path(self):
        for wrong in ("0.22.0", "0.21.1", "0.21.00"):
            with self.subTest(wrong=wrong):
                self.clear_tool()
                self.fake_deny(wrong)
                done = self.run_script()
                self.assertEqual(done.returncode, 1)
                self.assertIn("is not 0.21.0", done.stderr)

    def clear_tool(self):
        shutil.rmtree(self.home / ".cache", ignore_errors=True)


def test_job_steps_by_name():
    return {s["name"]: s for s in test_job_steps() if "name" in s}


if __name__ == "__main__":
    unittest.main()
