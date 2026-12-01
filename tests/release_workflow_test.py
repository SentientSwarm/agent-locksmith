"""Release workflow contract and scripts/release-notes.py checks (no hosted execution)."""

import hashlib
import importlib.util
import json
import re
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("release_notes", ROOT / "scripts/release-notes.py")
assert SPEC is not None and SPEC.loader is not None
R = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(R)


REV = "a" * 40


def notices_text(revision: str = REV) -> bytes:
    # The header scripts/third-party-notices.py writes.
    return (
        f"THIRD-PARTY NOTICES\nagent-locksmith 3.0.0, revision {revision}\n"
        "Targets: x86_64-unknown-linux-gnu\nCrates: 1\n"
    ).encode()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def assets(root: Path, version: str = "3.0.0", revision: str = REV) -> Path:
    files = {name: name.encode() for name in R.BINARIES}
    files[R.NOTICES] = notices_text(revision)
    for name, data in files.items():
        (root / name).write_bytes(data)
    (root / "SHA256SUMS").write_text("".join(f"{sha(files[n])}  {n}\n" for n in sorted(files)))
    (root / "validation.json").write_text(
        json.dumps({
            "source": {"version": version, "revision": revision},
            "third_party_notices": {
                "file": R.NOTICES, "sha256": sha(files[R.NOTICES]), "revision": revision,
                "targets": ["x86_64-unknown-linux-gnu"], "crate_count": 1,
                "generator": "scripts/third-party-notices.py",
            },
        })
    )
    return root


def rewrite_sums(root: Path, names) -> None:
    (root / "SHA256SUMS").write_text(
        "".join(f"{sha((root / n).read_bytes())}  {n}\n" for n in sorted(names))
    )


class ReleaseWorkflow(unittest.TestCase):
    def setUp(self):
        self.value = yaml.load(
            (ROOT / ".github/workflows/release.yml").read_text(), Loader=yaml.BaseLoader
        )

    def test_publishes_validated_bytes_only_from_a_tag_push(self):
        jobs = self.value["jobs"]
        self.assertEqual(jobs["validate"]["uses"], "./.github/workflows/native-validation.yml")
        self.assertEqual(self.value["permissions"], {"contents": "read"})
        self.assertNotIn("permissions", jobs["check"])  # read-only on every event
        publish = jobs["publish"]
        self.assertEqual(publish["permissions"], {"contents": "write", "actions": "read"})
        self.assertIn("github.event_name == 'push'", publish["if"])
        self.assertIn("startsWith(github.ref, 'refs/tags/v')", publish["if"])
        self.assertEqual(set(publish["needs"]), {"validate", "check"})
        runs = [s.get("run", "") for s in publish["steps"]]
        create = next(i for i, r in enumerate(runs) if "gh release create" in r)
        check = next(i for i, r in enumerate(runs) if "release-notes.py" in r)
        gate = next(i for i, r in enumerate(runs) if "actions/workflows/ci.yml/runs" in r)
        self.assertLess(check, create)
        self.assertLess(gate, create)
        self.assertIn("event=push&status=success", runs[gate])
        for name in ("locksmith-*", "locksmithd-*", "SHA256SUMS", "validation.json"):
            self.assertIn(name, runs[create])
        self.assertFalse(any("cargo " in r for r in runs))

    def test_downloads_the_artifact_validation_produced(self):
        jobs = self.value["jobs"]
        for job in ("check", "publish"):
            download = next(
                s for s in jobs[job]["steps"] if s.get("uses") == "actions/download-artifact@v4"
            )
            self.assertEqual(download["with"]["name"], "${{ needs.validate.outputs.artifact }}")
        native = yaml.load(
            (ROOT / ".github/workflows/native-validation.yml").read_text(), Loader=yaml.BaseLoader
        )
        self.assertEqual(
            native["on"]["workflow_call"]["outputs"]["artifact"]["value"],
            "${{ jobs.aggregate.outputs.artifact }}",
        )
        self.assertEqual(
            native["jobs"]["aggregate"]["outputs"]["artifact"], "native-complete-${{ github.run_attempt }}"
        )

    def test_checkout_does_not_persist_credentials(self):
        checkout = next(
            s
            for s in self.value["jobs"]["publish"]["steps"]
            if s.get("uses") == "actions/checkout@v4"
        )
        self.assertEqual(checkout["with"]["persist-credentials"], "false")


class ReleaseNotes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_complete_asset_set_passes(self):
        R.check_assets(assets(self.dir), "3.0.0", REV)

    def test_nine_files_and_a_seven_line_sha256sums(self):
        assets(self.dir)
        self.assertEqual(
            R.EXPECTED,
            set(R.BINARIES) | {"THIRD-PARTY-NOTICES.txt", "SHA256SUMS", "validation.json"},
        )
        self.assertEqual(len(R.EXPECTED), 9)
        self.assertEqual(len((self.dir / "SHA256SUMS").read_text().splitlines()), 7)

    def test_missing_notices_refuse(self):
        assets(self.dir)
        (self.dir / R.NOTICES).unlink()
        with self.assertRaisesRegex(ValueError, "missing \\['THIRD-PARTY-NOTICES.txt'\\]"):
            R.check_assets(self.dir, "3.0.0", REV)

    def test_sha256sums_without_the_notices_refuses(self):
        assets(self.dir)
        rewrite_sums(self.dir, R.BINARIES)  # the 3.0.0 six-line form
        with self.assertRaisesRegex(ValueError, "does not list exactly the six binaries and THIRD-PARTY"):
            R.check_assets(self.dir, "3.0.0", REV)

    def test_notices_that_do_not_match_sha256sums_refuse(self):
        assets(self.dir)
        with (self.dir / R.NOTICES).open("ab") as notices:
            notices.write(b"appended\n")
        with self.assertRaisesRegex(ValueError, "THIRD-PARTY-NOTICES.txt does not match SHA256SUMS"):
            R.check_assets(self.dir, "3.0.0", REV)

    def test_notices_for_another_revision_refuse(self):
        assets(self.dir)
        (self.dir / R.NOTICES).write_bytes(notices_text("b" * 40))
        rewrite_sums(self.dir, R.LISTED)  # consistent checksums, wrong header
        with self.assertRaisesRegex(ValueError, f"is for revision {'b' * 40}, not this run's"):
            R.check_assets(self.dir, "3.0.0", REV)

    def test_notices_without_a_revision_header_refuse(self):
        assets(self.dir)
        (self.dir / R.NOTICES).write_bytes(b"some other file\n")
        rewrite_sums(self.dir, R.LISTED)
        with self.assertRaisesRegex(ValueError, "no revision in its header"):
            R.check_assets(self.dir, "3.0.0", REV)

    def test_validation_json_must_record_these_notices(self):
        for change, reason in (
            (lambda v: v.pop("third_party_notices"), "no third_party_notices record"),
            (lambda v: v["third_party_notices"].update(sha256="0" * 64), "does not match"),
            (lambda v: v["third_party_notices"].update(revision="b" * 40), "third_party_notices revision"),
        ):
            with self.subTest(reason=reason):
                assets(self.dir)
                value = json.loads((self.dir / "validation.json").read_text())
                change(value)
                (self.dir / "validation.json").write_text(json.dumps(value))
                with self.assertRaisesRegex(ValueError, reason):
                    R.check_assets(self.dir, "3.0.0", REV)

    def test_missing_daemon_or_extra_file_refuses(self):
        assets(self.dir)
        (self.dir / "locksmithd-linux-amd64").unlink()
        with self.assertRaisesRegex(ValueError, "locksmithd-linux-amd64"):
            R.check_assets(self.dir, "3.0.0", REV)

    def test_changed_bytes_refuse(self):
        assets(self.dir)
        (self.dir / "locksmith-darwin-arm64").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "does not match SHA256SUMS"):
            R.check_assets(self.dir, "3.0.0", REV)

    def test_validated_revision_must_match_this_run(self):
        with self.assertRaisesRegex(ValueError, "validated revision"):
            R.check_assets(assets(self.dir, revision="b" * 40), "3.0.0", REV)

    def test_validated_version_must_match_cargo(self):
        with self.assertRaisesRegex(ValueError, "validated version"):
            R.check_assets(assets(self.dir, "2.9.0"), "3.0.0", REV)

    def test_tag_must_name_cargo_version(self):
        R.check_ref("refs/tags/v3.0.0", "3.0.0")
        R.check_ref("refs/heads/main", "3.0.0")
        R.check_ref("refs/pull/1/merge", "3.0.0")
        with self.assertRaisesRegex(ValueError, "v3.0.1"):
            R.check_ref("refs/tags/v3.0.1", "3.0.0")

    def test_changelog_section_keeps_subsections_and_stops_at_next_release(self):
        text = "# Changelog\n\n## 3.0.0\n\n- one\n\n### Changed\n\n- two\n\n## 2.8.0\n\n- old\n"
        self.assertEqual(
            R.changelog_section(text, "3.0.0"), "- one\n\n### Changed\n\n- two"
        )
        with self.assertRaisesRegex(ValueError, "no section"):
            R.changelog_section(text, "3.1.0")

    def test_repository_changelog_has_this_version(self):
        self.assertTrue(
            R.changelog_section((ROOT / "CHANGELOG.md").read_text(), R.version(ROOT))
        )

    def test_the_manifest_version_is_the_newest_changelog_section(self):
        # A new CHANGELOG section and the Cargo version move together, so notes come from it.
        # An "## Unreleased" section may sit above it between releases.
        newest = re.search(r"^## (\d\S*)$", (ROOT / "CHANGELOG.md").read_text(), re.MULTILINE).group(1)
        self.assertEqual(R.version(ROOT), newest)

    def test_six_binaries_for_the_three_shipped_platforms(self):
        self.assertEqual(R.SUFFIXES, ["linux-amd64", "linux-arm64", "darwin-arm64"])
        self.assertEqual(len(R.BINARIES), 6)

    def test_an_intel_mac_pair_is_refused(self):
        assets(self.dir)
        (self.dir / "locksmith-darwin-amd64").write_bytes(b"x")
        with self.assertRaisesRegex(ValueError, "extra .*locksmith-darwin-amd64"):
            R.check_assets(self.dir, "3.0.0", REV)

    def test_notes_list_only_the_shipped_platforms(self):
        text = R.notes("- body")
        for suffix in R.SUFFIXES:
            self.assertIn(f"`{suffix}`", text)
        self.assertNotIn("darwin-amd64", text)
        self.assertIn("Intel Mac, build from source", text)
        self.assertIn("All six", text)
        self.assertIn(
            "`THIRD-PARTY-NOTICES.txt` carries the licenses and notices of the third-party code",
            text,
        )

    def test_release_notes_fit_in_a_github_release_body(self):
        # GitHub refuses a release body over 125,000 characters.
        body = R.changelog_section((ROOT / "CHANGELOG.md").read_text(), R.version(ROOT))
        self.assertLess(len(R.notes(body)), 125_000)


class ThreeZeroZeroChangelogTest(unittest.TestCase):
    """The 3.0.0 section is the whole release and reads as shipped (AGENT-214)."""

    def setUp(self):
        self.text = (ROOT / "CHANGELOG.md").read_text()
        self.section = R.changelog_section(self.text, "3.0.0")

    def test_breaking_legacy_mode_removal_leads(self):
        first = re.search(r"^### (.+)\n\n- (.+)", self.section, re.MULTILINE)
        self.assertEqual(first.group(1), "Removed")
        self.assertIn("**Breaking:** legacy mode", first.group(2))

    def test_no_unreleased_section_sits_above_3_0_0_before_the_tag(self):
        if R.version(ROOT) == "3.0.0":
            self.assertNotIn("## Unreleased", self.text)

    def test_nothing_says_3_0_0_cannot_open_its_own_databases(self):
        for path in [ROOT / "CHANGELOG.md", *sorted((ROOT / "docs").rglob("*.md"))]:
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertNotRegex(path.read_text(), r"3\.0\.0 binary|3\.0\.0 cannot")

    def test_docs_name_the_three_shipped_platforms_and_no_intel_mac_download(self):
        install = (ROOT / "docs/guide/01-install.md").read_text()
        self.assertIn("platform=linux-amd64   # or linux-arm64, darwin-arm64\n", install)
        self.assertIn("no Intel Mac\n(darwin-amd64) downloads", install)
        upgrading = re.search(r"^### Upgrading\n(.*?)(?=^### |\Z)", self.section,
                              re.MULTILINE | re.DOTALL).group(1)
        self.assertIn("Linux amd64, Linux arm64 and macOS arm64", upgrading)
        self.assertIn("build from source", upgrading)
        for path in [ROOT / "README.md", *sorted((ROOT / "docs").glob("[!a]*/**/*.md"))]:
            if path.is_file():
                with self.subTest(path=path.relative_to(ROOT)):
                    text = path.read_text()
                    self.assertNotRegex(text, r"(locksmithd?|\$platform|download)[^\n]*darwin-amd64"
                                              r"|or linux-arm64, darwin-amd64")

    def test_upgrading_names_the_migrations_from_each_prior_build(self):
        upgrading = re.search(r"^### Upgrading\n(.*?)(?=^### |\Z)", self.section,
                              re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(upgrading)
        note = upgrading.group(1)
        self.assertIn("From v2.8.0 it\n  applies migrations 0009 to", note)
        self.assertIn("b0cf08c", note)
        self.assertIn("restoring the backup", note)
        if R.version(ROOT) == "3.0.0":
            newest = max(p.name[:4] for p in (ROOT / "migrations").glob("[0-9]*.sql"))
            self.assertIn(f"0009 to {newest}", note)
            self.assertIn(f"0023 to {newest}", note)

    def subsection(self, title):
        found = re.search(rf"^### {title}\n(.*?)(?=^### |\Z)", self.section,
                          re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(found, title)
        return found.group(1)

    def test_skill_surface_is_added_and_the_codex_guidance_fix_is_listed(self):
        # AGENT-414 D-008: the new agent surface and the seeded codex fix.
        added = self.subsection("Added")
        for term in ("`GET /skill/{name}`", "`skills/`", "`Service guide`",
                     "`Model connections`", "`service`", "`skill`",
                     "`metadata.service`", "`invalid_metadata`"):
            self.assertIn(term, added)
        fixed = self.subsection("Fixed")
        self.assertIn("seeded `codex` model now gets the Codex service\n  skill", fixed)

    def test_section_doc_links_resolve(self):
        # Every relative link in the 3.0.0 section names a file, and its
        # #anchor a heading in it (GitHub's slug rule).
        def slugs(path):
            out = set()
            for heading in re.findall(r"^#+ (.+)$", path.read_text(), re.MULTILINE):
                slug = re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")
                out.add(slug)
            return out

        links = re.findall(r"\]\(((?:docs|README|CHANGELOG)[^)\s]*)\)", self.section)
        self.assertGreater(len(links), 10)
        for link in links:
            with self.subTest(link=link):
                target, _, anchor = link.partition("#")
                path = ROOT / target
                self.assertTrue(path.is_file(), link)
                if anchor and path.suffix == ".md":
                    self.assertIn(anchor, slugs(path), link)


if __name__ == "__main__":
    unittest.main()
