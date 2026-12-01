"""Offline tests for scripts/third-party-notices.py (AGENT-416 F-002).

Small fixture metadata and package directories under a temp dir stand in for
`cargo metadata`; a fake `cargo` (the CARGO environment variable) serves them.
Run: python3 -B -m unittest tests/third_party_notices_test.py
"""

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("third_party_notices", ROOT / "scripts" / "third-party-notices.py")
tpn = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tpn)

FAKE_CARGO = """#!{python}
import json, os, sys, time
mode = open(os.path.join(os.environ["FIXTURE"], "mode")).read().strip()
if mode == "sleep":
    time.sleep(60)
if mode == "fail":
    sys.stderr.write("error: lock file needs to be updated\\n")
    sys.exit(101)
triple = sys.argv[sys.argv.index("--filter-platform") + 1]
assert "--locked" in sys.argv and "--offline" in sys.argv
sys.stdout.write(open(os.path.join(os.environ["FIXTURE"], triple + ".json")).read())
"""


STD_REPORT = """<html><head><title>Copyright notices for The Rust Standard Library</title></head><body>
<h1>Copyright notices for The Rust Standard Library</h1>
<p>The Rust Standard Library is dual-licensed under Apache 2.0 and MIT terms.</p>
<div><p><b>File/Directory:</b> <code>library/core/src/unicode/unicode_data.rs</code></p>
<p><b>License:</b> <code>Unicode-3.0</code></p>
<p><b>License:</b> <code>Apache-2.0 OR MIT</code></p>
<p><b>Copyright:</b> 1991-2024 Unicode, Inc &amp; others</p></div>
<details><summary>LICENSE-MIT</summary><pre>Upstream dep license
    indented line &lt;kept&gt;
</pre></details>
</body></html>
"""


class Fixture:
    """A fake repo (git, LICENSE), fake package dirs and per-triple metadata."""

    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        self.repo = tmp / "repo"
        self.repo.mkdir()
        (self.repo / "Cargo.toml").write_text('[package]\nname = "root"\n')
        (self.repo / "LICENSE").write_text("Root license text\n")
        git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
        subprocess.run([*git, "init", "-q"], cwd=self.repo, check=True)
        subprocess.run([*git, "add", "."], cwd=self.repo, check=True)
        subprocess.run([*git, "commit", "-q", "-m", "fixture"], cwd=self.repo, check=True)
        self.revision = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=self.repo, capture_output=True, text=True, check=True
        ).stdout.strip()
        self.cargo = tmp / "cargo"
        self.cargo.write_text(FAKE_CARGO.format(python=sys.executable))
        self.cargo.chmod(0o755)
        self.meta = tmp / "meta"
        self.meta.mkdir()
        (self.meta / "mode").write_text("ok")
        self.overrides = tmp / "overrides.json"
        self.overrides.write_text('{"crates": {}}')
        self.packages: dict[str, dict] = {}
        # A stand-in for <sysroot>/share/doc/rust: the library copyright report and its license texts.
        self.std_doc = tmp / "sysroot" / "share" / "doc" / "rust"
        (self.std_doc / "licenses").mkdir(parents=True)
        self.std_report = self.std_doc / "COPYRIGHT-library.html"
        self.std_report.write_text(STD_REPORT)
        (self.std_doc / "licenses" / "Unicode-3.0.txt").write_text("UNICODE LICENSE V3 text\n")
        (self.std_doc / "licenses" / "GPL-2.0-only.txt").write_text("GNU GENERAL PUBLIC LICENSE text\n")
        (self.std_doc / "licenses" / "MIT.txt").write_text("MIT TEMPLATE <year> <copyright holders>\n")

    def package(self, name, version="1.0.0", files=None, license="MIT", authors=(), license_file=None):
        pdir = self.tmp / "pkgs" / f"{name}-{version}"
        pdir.mkdir(parents=True)
        (pdir / "Cargo.toml").write_text("# not read\n")
        for fname, data in (files or {}).items():
            (pdir / fname).parent.mkdir(parents=True, exist_ok=True)
            (pdir / fname).write_bytes(data)
        self.packages[name] = {
            "id": f"registry+x#{name}@{version}", "name": name, "version": version,
            "manifest_path": str(pdir / "Cargo.toml"), "license": license, "license_file": license_file,
            "repository": f"https://example.invalid/{name}", "authors": list(authors),
        }

    def metadata(self, triple, edges):
        """edges: {crate or 'root': [(dep crate, kind)]}; kind None, 'dev' or 'build'."""
        root = {"id": "path+root#1.0.0", "name": "root", "version": "1.0.0", "license": "MIT",
                "license_file": None, "repository": None, "authors": [],
                "manifest_path": str(self.repo / "Cargo.toml")}
        pid = lambda n: root["id"] if n == "root" else self.packages[n]["id"]
        nodes = [
            {"id": pid(n), "deps": [
                {"name": d, "pkg": pid(d), "dep_kinds": [{"kind": k, "target": None}]} for d, k in deps]}
            for n, deps in edges.items()
        ]
        present = {n for n in edges} | {d for deps in edges.values() for d, _ in deps}
        packages = [root] + [self.packages[n] for n in sorted(present - {"root"})]
        doc = {"packages": packages, "resolve": {"root": root["id"], "nodes": nodes}}
        (self.meta / f"{triple}.json").write_text(json.dumps(doc))

    def metadata_all(self, edges):
        for t in tpn.TARGETS:
            self.metadata(t, edges)

    def run(self, *args, timeout=None, std_report=True, env_extra=None):
        std_report = self.std_report if std_report is True else std_report
        argv = [*args, "--manifest-path", str(self.repo / "Cargo.toml"), "--overrides", str(self.overrides)]
        if std_report is not None:
            argv += ["--std-copyright", str(std_report)]
        if timeout:
            argv += ["--timeout", str(timeout)]
        env = {"CARGO": str(self.cargo), "FIXTURE": str(self.meta), **(env_extra or {})}
        err, out = io.StringIO(), io.StringIO()
        with unittest.mock.patch.dict(os.environ, env), contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            rc = tpn.main(argv)
        return rc, out.getvalue(), err.getvalue()



class NoticesTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.fx = Fixture(Path(self._tmp.name))
        self.out = self.fx.tmp / "out" / "THIRD-PARTY-NOTICES.txt"

    def generate(self):
        rc, stdout, stderr = self.fx.run("--out", str(self.out))
        self.assertEqual(rc, 0, stderr)
        return self.out.read_bytes(), json.loads(stdout)

    def test_normal_edges_followed_and_dev_and_build_edges_skipped(self):
        fx = self.fx
        for n in ("a", "b", "devonly", "buildonly", "bd"):
            fx.package(n, files={"LICENSE": f"license of {n}\n".encode()})
        fx.metadata_all({
            "root": [("a", None), ("devonly", "dev"), ("buildonly", "build")],
            "a": [("b", None)], "b": [("bd", "build")], "devonly": [], "buildonly": [], "bd": [],
        })
        data, summary = self.generate()
        self.assertEqual(summary["crate_count"], 2)
        self.assertIn(b"license of a\n", data)
        self.assertIn(b"license of b\n", data)
        for n in (b"devonly", b"buildonly", b"license of bd"):
            self.assertNotIn(n, data)

    def test_crate_reached_by_normal_and_build_edges_ships(self):
        fx = self.fx
        fx.package("a", files={"LICENSE": b"a\n"})
        fx.package("shared", files={"LICENSE": b"shared text\n"})
        fx.metadata_all({"root": [("a", None), ("shared", "build")], "a": [("shared", None)], "shared": []})
        data, summary = self.generate()
        self.assertEqual(summary["crate_count"], 2)
        self.assertIn(b"shared text\n", data)

    def test_union_over_targets(self):
        fx = self.fx
        for n in ("common", "linuxonly", "maconly"):
            fx.package(n, files={"LICENSE": f"text {n}\n".encode()})
        fx.metadata("x86_64-unknown-linux-gnu", {"root": [("common", None), ("linuxonly", None)], "common": [], "linuxonly": []})
        fx.metadata("aarch64-unknown-linux-gnu", {"root": [("common", None), ("linuxonly", None)], "common": [], "linuxonly": []})
        fx.metadata("aarch64-apple-darwin", {"root": [("common", None), ("maconly", None)], "common": [], "maconly": []})
        data, summary = self.generate()
        self.assertEqual(summary["crate_count"], 3)
        for n in (b"text common", b"text linuxonly", b"text maconly"):
            self.assertIn(n, data)

    def test_license_files_copied_verbatim(self):
        fx = self.fx
        raw = b"CRLF line\r\nnon-utf8 \xff\xfe bytes\r\nno trailing newline"
        fx.package("odd", files={
            "LICENSE.httprouter": b"Copyright (c) 2013 Julien Schmidt\n",
            "license-mit": raw,
            "COPYING": b"copying\n", "NOTICE.md": b"notice\n", "COPYRIGHT": b"copyright\n", "LICENCE": b"licence\n",
            "README.md": b"not a license\n", "docs": b"",
        }, license_file="legal/TERMS")
        (self.fx.tmp / "pkgs" / "odd-1.0.0" / "legal").mkdir()
        (self.fx.tmp / "pkgs" / "odd-1.0.0" / "legal" / "TERMS").write_bytes(b"declared file\n")
        fx.metadata_all({"root": [("odd", None)], "odd": []})
        data, _ = self.generate()
        self.assertIn(b"--- odd-1.0.0/LICENSE.httprouter ---\nCopyright (c) 2013 Julien Schmidt\n", data)
        self.assertIn(raw, data)
        for text in (b"copying\n", b"notice\n", b"copyright\n", b"licence\n", b"declared file\n"):
            self.assertIn(text, data)
        self.assertNotIn(b"not a license", data)

    def test_identical_texts_are_printed_once(self):
        fx = self.fx
        text = b"The same long license text\n"
        fx.package("one", files={"LICENSE": text})
        fx.package("two", files={"LICENSE-MIT": text})
        fx.metadata_all({"root": [("one", None), ("two", None)], "one": [], "two": []})
        data, _ = self.generate()
        self.assertEqual(data.count(text), 1)
        self.assertIn(b"--- two-1.0.0/LICENSE-MIT ---\nIdentical to one-1.0.0/LICENSE", data)

    def test_header_root_license_and_standard_library_section(self):
        fx = self.fx
        fx.package("a", files={"LICENSE": b"a\n"})
        fx.metadata_all({"root": [("a", None)], "a": []})
        data, summary = self.generate()
        text = data.decode()
        self.assertTrue(text.startswith("THIRD-PARTY NOTICES\nroot 1.0.0, revision " + fx.revision + "\n"))
        self.assertIn("Targets: " + ", ".join(tpn.TARGETS), text)
        self.assertIn("Crates: 1\n", text)
        self.assertIn("Root license text\n", text)
        self.assertIn("Rust standard library\nLicense: MIT OR Apache-2.0\nCopyright (c) The Rust Project Contributors", text)
        self.assertIn((ROOT / "licenses" / "Apache-2.0.txt").read_text(), text)
        for placeholder in ("<copyright holders>", "<year>"):
            self.assertNotIn(placeholder, text)
        self.assertEqual(summary["revision"], fx.revision)

    def test_output_is_deterministic(self):
        fx = self.fx
        for n in ("b", "a"):
            fx.package(n, files={"LICENSE": f"{n}\n".encode()})
        fx.metadata_all({"root": [("b", None), ("a", None)], "a": [], "b": []})
        first, _ = self.generate()
        second, _ = self.generate()
        self.assertEqual(first, second)
        self.assertLess(first.index(b"\na 1.0.0\n"), first.index(b"\nb 1.0.0\n"))

    def test_overrides(self):
        fx = self.fx
        fx.package("bare", files={}, authors=["Ada Lovelace <ada@example.invalid>"], license="MIT OR Apache-2.0")
        fx.package("ours", files={})
        fx.package("sdk", files={"LICENSE": b"sdk license\n"})
        fx.overrides.write_text(json.dumps({"crates": {
            "bare": {"license_texts": ["MIT", "Apache-2.0"]},
            "ours": {"repo_license": True},
            "sdk": {"note": "root modified this SDK; see the patch."},
        }}))
        fx.metadata_all({"root": [("bare", None), ("ours", None), ("sdk", None)], "bare": [], "ours": [], "sdk": []})
        text = self.generate()[0].decode()
        self.assertIn("Copyright (c) Ada Lovelace <ada@example.invalid>\n\n" + (ROOT / "licenses" / "MIT.txt").read_text(), text)
        self.assertIn("Copyright (c) Ada Lovelace <ada@example.invalid>\n\n" + (ROOT / "licenses" / "Apache-2.0.txt").read_text(), text)
        self.assertIn("--- ours-1.0.0: the root LICENSE ---\nIdentical to root/LICENSE", text)
        self.assertIn("Note: root modified this SDK; see the patch.\n", text)
        self.assertNotIn("<copyright holders>", text)

    def test_nested_license_files_are_collected(self):
        fx = self.fx
        fx.package("a", files={
            "LICENSE": b"a root\n",
            "src/polyfill/once_cell/LICENSE-MIT": b"once_cell mit\n",
            "third_party/fiat/LICENSE": b"fiat\n",
            "src/lib.rs": b"not a license\n",
            "sub/Cargo.toml": b"# nested package\n",
            "sub/LICENSE": b"nested package license\n",
            "target/LICENSE": b"build output\n",
        })
        fx.metadata_all({"root": [("a", None)], "a": []})
        text = self.generate()[0].decode()
        self.assertIn("--- a-1.0.0/src/polyfill/once_cell/LICENSE-MIT ---\nonce_cell mit\n", text)
        self.assertIn("--- a-1.0.0/third_party/fiat/LICENSE ---\nfiat\n", text)
        self.assertNotIn("not a license", text)
        self.assertNotIn("nested package license", text)
        self.assertNotIn("build output", text)

    def test_licenses_directory_is_collected_without_an_override(self):
        fx = self.fx
        fx.package("reuse", files={"LICENSES/MIT.txt": b"Copyright 2018 Original Holder\nMIT\n",
                                   "LICENSES/Apache-2.0.txt": b"apache text\n"})
        fx.metadata_all({"root": [("reuse", None)], "reuse": []})
        text = self.generate()[0].decode()
        self.assertIn("--- reuse-1.0.0/LICENSES/MIT.txt ---\nCopyright 2018 Original Holder\n", text)
        self.assertIn("--- reuse-1.0.0/LICENSES/Apache-2.0.txt ---\napache text\n", text)

    def test_refuses_stored_text_override_for_crate_with_license_files(self):
        fx = self.fx
        fx.package("has", files={"LICENSES/MIT.txt": b"real\n"}, authors=["A"])
        fx.overrides.write_text('{"crates": {"has": {"license_texts": ["MIT"]}}}')
        fx.metadata_all({"root": [("has", None)], "has": []})
        self.assertIn("has 1.0.0: has its own license files", self.refused("--out", str(self.out)))

    def test_standard_library_report_and_its_licenses(self):
        fx = self.fx
        fx.package("a", files={"LICENSE": b"a\n"})
        fx.metadata_all({"root": [("a", None)], "a": []})
        text = self.generate()[0].decode()
        self.assertIn("1991-2024 Unicode, Inc & others", text)
        self.assertIn("Upstream dep license\n    indented line <kept>\n", text)
        self.assertNotIn("<p>", text)
        self.assertIn("UNICODE LICENSE V3 text\n", text)
        self.assertNotIn("GNU GENERAL PUBLIC LICENSE", text)
        self.assertNotIn("MIT TEMPLATE", text)  # MIT and Apache-2.0 print once, with the holder line
        self.assertIn("--- Rust standard library: licenses/Unicode-3.0.txt (the toolchain's license template", text)

    def test_refuses_without_the_standard_library_report(self):
        fx = self.fx
        fx.package("a", files={"LICENSE": b"a\n"})
        fx.metadata_all({"root": [("a", None)], "a": []})
        rc, _stdout, stderr = fx.run("--out", str(self.out), std_report=fx.tmp / "missing.html")
        self.assertEqual(rc, 1)
        self.assertIn("standard library copyright report", stderr)
        self.assertFalse(self.out.exists())

    def test_standard_library_report_defaults_to_the_rustc_sysroot(self):
        fx = self.fx
        fx.package("a", files={"LICENSE": b"a\n"})
        fx.metadata_all({"root": [("a", None)], "a": []})
        rustc = fx.tmp / "rustc"
        rustc.write_text(f"#!/bin/sh\n[ \"$1 $2\" = '--print sysroot' ] && echo {fx.tmp / 'sysroot'}\n")
        rustc.chmod(0o755)
        rc, _stdout, stderr = fx.run("--out", str(self.out), std_report=None, env_extra={"RUSTC": str(rustc)})
        self.assertEqual(rc, 0, stderr)
        self.assertIn("1991-2024 Unicode, Inc", self.out.read_text())

    def refused(self, *args, **kw):
        rc, stdout, stderr = self.fx.run(*args, **kw)
        self.assertEqual(rc, 1, (stdout, stderr))
        self.assertEqual(stdout, "")
        self.assertFalse(self.out.exists())
        self.assertFalse(self.out.with_name(self.out.name + ".partial").exists())
        return stderr

    def test_refuses_crate_with_no_license_file_and_no_override(self):
        fx = self.fx
        fx.package("naked", files={"README.md": b"x"})
        fx.metadata_all({"root": [("naked", None)], "naked": []})
        self.assertIn("naked 1.0.0", self.refused("--out", str(self.out)))

    def test_refuses_license_text_override_without_authors(self):
        fx = self.fx
        fx.package("anon", files={})
        fx.overrides.write_text('{"crates": {"anon": {"license_texts": ["MIT"]}}}')
        fx.metadata_all({"root": [("anon", None)], "anon": []})
        self.assertIn("anon 1.0.0", self.refused("--out", str(self.out)))

    def test_override_authors_stand_in_for_missing_cargo_authors(self):
        fx = self.fx
        fx.package("anon", files={})
        fx.overrides.write_text('{"crates": {"anon": {"license_texts": ["MIT"], "authors": ["Grace Hopper"]}}}')
        fx.metadata_all({"root": [("anon", None)], "anon": []})
        text = self.generate()[0].decode()
        self.assertIn("Copyright (c) Grace Hopper\n\n" + (ROOT / "licenses" / "MIT.txt").read_text(), text)

    def test_crate_authors_win_over_override_authors(self):
        fx = self.fx
        fx.package("both", files={}, authors=["Ada Lovelace"])
        fx.overrides.write_text('{"crates": {"both": {"license_texts": ["MIT"], "authors": ["Grace Hopper"]}}}')
        fx.metadata_all({"root": [("both", None)], "both": []})
        text = self.generate()[0].decode()
        self.assertIn("Copyright (c) Ada Lovelace\n\n", text)
        self.assertNotIn("Grace Hopper", text)

    def test_refuses_override_authors_not_a_list_of_strings(self):
        for i, bad in enumerate(('"Grace Hopper"', "[]", '[""]', "[1]", '["Grace", 2]')):
            with self.subTest(authors=bad):
                fx = self.fx
                name = f"anon{i}"
                fx.package(name, files={})
                fx.overrides.write_text('{"crates": {"%s": {"license_texts": ["MIT"], "authors": %s}}}' % (name, bad))
                fx.metadata_all({"root": [(name, None)], name: []})
                self.assertIn(name, self.refused("--out", str(self.out)))

    def test_refuses_stale_override(self):
        fx = self.fx
        fx.package("a", files={"LICENSE": b"a\n"})
        fx.overrides.write_text('{"crates": {"gone-crate": {"repo_license": true}}}')
        fx.metadata_all({"root": [("a", None)], "a": []})
        self.assertIn("gone-crate", self.refused("--out", str(self.out)))

    def test_refuses_when_cargo_metadata_fails(self):
        self.fx.package("a", files={"LICENSE": b"a\n"})
        self.fx.metadata_all({"root": [("a", None)], "a": []})
        (self.fx.meta / "mode").write_text("fail")
        self.assertIn("cargo metadata failed for x86_64-unknown-linux-gnu", self.refused("--out", str(self.out)))

    def test_refuses_when_cargo_metadata_times_out(self):
        self.fx.package("a", files={"LICENSE": b"a\n"})
        self.fx.metadata_all({"root": [("a", None)], "a": []})
        (self.fx.meta / "mode").write_text("sleep")
        stderr = self.refused("--out", str(self.out), timeout=1)
        self.assertIn("timed out after 1s", stderr)

    def test_refuses_when_cargo_is_missing(self):
        self.fx.package("a", files={"LICENSE": b"a\n"})
        self.fx.metadata_all({"root": [("a", None)], "a": []})
        self.fx.cargo.unlink()
        self.assertIn("could not run", self.refused("--out", str(self.out)))

    def test_check_writes_nothing_and_prints_the_crate_count(self):
        self.fx.package("a", files={"LICENSE": b"a\n"})
        self.fx.metadata_all({"root": [("a", None)], "a": []})
        rc, stdout, stderr = self.fx.run("--check")
        self.assertEqual(rc, 0, stderr)
        self.assertEqual(json.loads(stdout)["crate_count"], 1)
        self.assertNotIn("file", json.loads(stdout))
        self.assertEqual([p.name for p in self.fx.tmp.iterdir() if p.name.startswith("THIRD")], [])

    def test_check_refuses_like_out(self):
        self.fx.package("naked", files={})
        self.fx.metadata_all({"root": [("naked", None)], "naked": []})
        rc, _, stderr = self.fx.run("--check")
        self.assertEqual(rc, 1)
        self.assertIn("naked 1.0.0", stderr)


if __name__ == "__main__":
    unittest.main()
