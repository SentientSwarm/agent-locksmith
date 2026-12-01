"""scripts/release-local.py asset-naming, checksum and rerun contract (offline, no builds)."""

import hashlib
import importlib.util
import json
import os
import platform
import shlex
import socket
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    assert spec is not None and spec.loader is not None
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


L = module("release_local", "scripts/release-local.py")
R = module("release_notes", "scripts/release-notes.py")
REV = "c" * 40
SOURCE = {"version": "3.0.0", "revision": REV, "tree": "d" * 40, "lock_sha256": "e" * 64}


def elf64(needed, machine=62):
    """Minimal little-endian ELF64 with a PT_LOAD and a PT_DYNAMIC naming `needed` as DT_NEEDED."""
    strings = b"\0" + b"".join(n.encode() + b"\0" for n in needed)
    offsets, at = [], 1
    for n in needed:
        offsets.append(at)
        at += len(n) + 1
    dyn_at = 64 + 56 * 2
    str_at = dyn_at + 16 * (len(needed) + 2)  # DT_NEEDED..., DT_STRTAB, DT_NULL, then the string table
    entries = [(1, o) for o in offsets] + [(5, 0x400000 + str_at), (0, 0)]
    dynamic = b"".join(struct.pack("<qQ", t, v) for t, v in entries)
    size = str_at + len(strings)
    header = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + struct.pack("<HHIQQQIHHHHHH", 3, machine, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, size, size, 0x1000)
    dyn = struct.pack("<IIQQQQQQ", 2, 6, dyn_at, 0x400000 + dyn_at, 0x400000 + dyn_at, len(dynamic), len(dynamic), 8)
    return header + load + dyn + dynamic + strings


def macho64(dylibs, cputype=0x100000c, kind=0xC):
    """Minimal little-endian 64-bit Mach-O naming `dylibs` as load-dylib commands of `kind`."""
    commands = b""
    for name in dylibs:
        body = name.encode() + b"\0"
        size = (24 + len(body) + 7) // 8 * 8
        commands += struct.pack("<IIIIII", kind, size, 24, 2, 0x10000, 0x10000) + body.ljust(size - 24, b"\0")
    return struct.pack("<IIIIIIII", 0xFEEDFACF, cputype, 0, 2, len(dylibs), len(commands), 0, 0) + commands


LIBRARIES = {  # what each target's FakeProducer binaries link: inside the allowlist
    "x86_64-unknown-linux-gnu": ["libc.so.6", "libm.so.6"],
    "aarch64-unknown-linux-gnu": ["libc.so.6", "libm.so.6"],
    "aarch64-apple-darwin": ["/usr/lib/libSystem.B.dylib"],
}


class FakeProducer:
    """Writes stand-in binaries the way a real build captures them."""

    def __init__(self, out, fail=(), refuse=(), label="Linux x86_64"):
        self.out, self.fail, self.refuse, self.label = Path(out), set(fail), set(refuse), label
        self.built, self.verified = [], []

    def build_and_smoke(self, target):
        self.built.append(target.suffix)
        if target.suffix in self.fail:
            raise L.Failed(f"{target.suffix} build exited 101")
        local = self.out / "targets" / target.suffix
        local.mkdir(parents=True, exist_ok=True)
        for name in target.names():
            (local / name).write_bytes(f"{name} {REV}".encode())
        return {"state": "smoked", "target": target.triple, "suffix": target.suffix, "revision": REV,
                "version": "3.0.0", "files": {n: L.sha256(local / n) for n in target.names()},
                "build": {"host": self.label, "rustc": "rustc 1.94.0", "builder": "cargo build",
                          "command": L.build_command(target), "seconds": 1,
                          "shared_libraries": {n: LIBRARIES[target.triple] for n in target.names()}},
                "smoke": {"method": target.smoke, "host": self.label, "wrapper": None, "result": {"checks": {}}}}

    def verify(self, target, sums):
        self.verified.append(target.suffix)
        self.sums = Path(sums).read_text()
        entries = dict(reversed(line.split("  ")) for line in self.sums.splitlines())
        ok = all(entries[n] == L.sha256(self.out / "targets" / target.suffix / n) for n in target.names())
        return {"accepted": ok, "wrong_revision_refused": target.suffix not in self.refuse}


class FakeNotices:
    """Writes a notices file the way scripts/third-party-notices.py does, outside --out."""

    def __init__(self, where, revision=REV, fail=False):
        self.where, self.revision, self.fail, self.calls = Path(where), revision, fail, 0

    def __call__(self):
        self.calls += 1
        if self.fail:
            raise L.Failed("third-party notices exited 1: refused: some-crate 1.0.0: no license file")
        self.where.mkdir(parents=True, exist_ok=True)
        path = self.where / L.NOTICES
        path.write_text(f"THIRD-PARTY NOTICES\nagent-locksmith 3.0.0, revision {self.revision}\n"
                        f"Targets: a, b, c\nCrates: 2\n\nrun {self.calls}\n")
        return path, {"crate_count": 2, "sha256": L.sha256(path), "revision": self.revision,
                      "targets": ["a", "b", "c"], "bytes": path.stat().st_size}


class ReleaseLocal(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name) / "out"
        self.out.mkdir()
        self.notices = FakeNotices(Path(self.tmp.name) / "work")
        self.logs = []

    def tearDown(self):
        self.tmp.cleanup()

    def run_release(self, producer, notices=None):
        return L.release(self.out, REV, SOURCE, producer, notices or self.notices, log=self.logs.append)

    def test_asset_names_are_release_yml_names(self):
        self.assertEqual(L.BINARIES, R.BINARIES)
        self.assertEqual(L.BINARIES, sorted(f"{role}-{s}" for role in ("locksmith", "locksmithd")
                                            for s in ("linux-amd64", "linux-arm64", "darwin-arm64")))
        self.assertLessEqual({t.triple for t in L.TARGETS}, set(L.C.TARGETS))
        workflow = yaml.load((ROOT / ".github/workflows/release.yml").read_text(), Loader=yaml.BaseLoader)
        create = next(s["run"] for s in workflow["jobs"]["publish"]["steps"] if "gh release create" in s.get("run", ""))
        for pattern in ("locksmith-*", "locksmithd-*", "SHA256SUMS", "validation.json"):
            self.assertIn(pattern, create)

    def test_builds_with_the_tested_recipe(self):
        for target in L.TARGETS:
            args = L.cargo_args(target)
            self.assertEqual(args[:2], ["+1.94.0", target.builder])
            self.assertIn("--locked", args)
            self.assertIn("--release", args)
            # AGENT-425 C8: the setting is in the command string itself, so it reaches the Mac over SSH
            self.assertTrue(L.build_command(target).endswith(" cargo " + shlex.join(args)), target.triple)
            self.assertIn(" AWS_LC_SYS_USE_SYSTEM=0 ", L.build_command(target), target.triple)
            self.assertEqual(args[args.index("--target") + 1], target.triple)
        smoke = {t.suffix: t.smoke for t in L.TARGETS}
        self.assertEqual(smoke, {"linux-amd64": "native", "linux-arm64": "qemu-user",
                                 "darwin-arm64": "native"})

    def test_darwin_amd64_is_not_built(self):
        # 3.0.0 ships no Intel Mac programs: nothing can smoke-test them.
        self.assertNotIn("x86_64-apple-darwin", {t.triple for t in L.TARGETS})
        self.assertFalse([n for n in L.BINARIES if "darwin-amd64" in n])

    def test_complete_run_writes_assets_release_notes_accepts(self):
        producer = FakeProducer(self.out)
        self.assertEqual(self.run_release(producer), {})
        assets = self.out / "assets"
        self.assertEqual({p.name for p in assets.iterdir()}, R.EXPECTED)
        self.assertEqual(len(R.EXPECTED), 9)  # six binaries, notices, SHA256SUMS, validation.json
        lines = (assets / "SHA256SUMS").read_text().splitlines()
        self.assertEqual(len(lines), 7)
        self.assertEqual([line.split("  ")[1] for line in lines], sorted([*L.BINARIES, L.NOTICES]))  # sorted
        for line in lines:
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((assets / name).read_bytes()).hexdigest(), digest)
        self.assertEqual(producer.sums, (assets / "SHA256SUMS").read_text())  # each pair verified against these seven
        self.assertEqual((assets / L.NOTICES).read_bytes(), (self.notices.where / L.NOTICES).read_bytes())
        R.check_assets(assets, "3.0.0", REV)  # what the publish step checks
        validation = json.loads((assets / "validation.json").read_text())
        self.assertEqual(validation["source"], SOURCE)
        self.assertEqual(set(validation["assets"]), set(L.BINARIES))
        for name, entry in validation["assets"].items():
            self.assertEqual(entry["revision"], REV)
            self.assertTrue({"target", "sha256", "build_platform", "rustc", "smoke", "verify"} <= set(entry), name)
        self.assertEqual(validation["assets"]["locksmith-linux-arm64"]["smoke"]["method"], "qemu-user")
        self.assertEqual(validation["third_party_notices"], {
            "file": "THIRD-PARTY-NOTICES.txt", "sha256": L.sha256(assets / L.NOTICES), "revision": REV,
            "targets": ["a", "b", "c"], "crate_count": 2, "generator": "scripts/third-party-notices.py"})

    def test_the_notices_generator_runs_on_the_pinned_toolchain(self):
        env = L.generator_env({"PATH": "/x"})
        self.assertEqual(env, {"PATH": "/x", "RUSTUP_TOOLCHAIN": L.TOOLCHAIN})
        source = (ROOT / "scripts" / "release-local.py").read_text()
        self.assertIn("str(src / NOTICES_GENERATOR), \"--out\", str(path)], cwd=src,\n                       env=generator_env(local.env)", source)

    def test_a_notices_failure_is_named_and_leaves_no_checksums(self):
        (self.out / "assets").mkdir()
        (self.out / "assets" / "SHA256SUMS").write_text("stale\n")  # from an earlier run
        notes = []
        failures = L.produce(self.out, REV, SOURCE, FakeProducer(self.out), lambda: notes.append(1),
                             FakeNotices(self.notices.where, fail=True), log=self.logs.append)
        self.assertEqual(list(failures), ["third-party notices"])
        self.assertIn("some-crate", failures["third-party notices"])
        self.assertEqual(notes, [])
        self.assertFalse((self.out / "assets").exists())
        self.assertFalse((self.out / "notes.md").exists())
        self.assertFalse(list(Path(self.tmp.name).rglob("SHA256SUMS")))

    def test_notices_for_another_revision_or_with_a_wrong_summary_fail(self):
        failures = self.run_release(FakeProducer(self.out), FakeNotices(self.notices.where, revision="b" * 40))
        self.assertEqual(list(failures), ["third-party notices"])
        self.assertIn("b" * 40, failures["third-party notices"])

        def lying():
            path, summary = self.notices()
            return path, {**summary, "sha256": "0" * 64}
        self.assertEqual(list(self.run_release(FakeProducer(self.out), lying)), ["third-party notices"])

        def missing():
            return self.notices.where / "nothing.txt", {}
        self.assertEqual(list(self.run_release(FakeProducer(self.out), missing)), ["third-party notices"])
        self.assertFalse(list(self.out.rglob("SHA256SUMS")))

    def test_notices_and_a_failed_target_are_both_named(self):
        failures = self.run_release(FakeProducer(self.out, fail={"darwin-arm64"}),
                                    FakeNotices(self.notices.where, fail=True))
        self.assertEqual(sorted(failures), ["darwin-arm64", "third-party notices"])
        self.assertFalse((self.out / "assets").exists())

    def test_a_failed_target_is_named_and_leaves_no_checksums(self):
        (self.out / "assets").mkdir()
        (self.out / "assets" / "SHA256SUMS").write_text("stale\n")  # from an earlier run
        failures = self.run_release(FakeProducer(self.out, fail={"darwin-arm64"}))
        self.assertEqual(list(failures), ["darwin-arm64"])
        self.assertFalse((self.out / "assets").exists())
        self.assertFalse(list(self.out.rglob("SHA256SUMS")))

    def test_a_pair_that_does_not_refuse_a_wrong_revision_fails(self):
        failures = self.run_release(FakeProducer(self.out, refuse={"linux-arm64"}))
        self.assertEqual(list(failures), ["linux-arm64"])
        self.assertFalse((self.out / "assets").exists())

    def test_rerun_reuses_verified_targets_and_rebuilds_only_the_failed_one(self):
        first = FakeProducer(self.out, fail={"darwin-arm64"})
        self.run_release(first)
        self.assertEqual(len(first.built), 3)
        second = FakeProducer(self.out)
        self.assertEqual(self.run_release(second), {})
        self.assertEqual(second.built, ["darwin-arm64"])
        third = FakeProducer(self.out)
        self.assertEqual(self.run_release(third), {})
        self.assertEqual((third.built, third.verified), ([], []))  # all verified: nothing redone
        self.assertEqual(self.notices.calls, 3)  # the notices are regenerated every run
        self.assertIn("run 3", (self.out / "assets" / L.NOTICES).read_text())
        R.check_assets(self.out / "assets", "3.0.0", REV)

    def test_a_changed_binary_or_another_commit_is_rebuilt(self):
        self.run_release(FakeProducer(self.out))
        (self.out / "targets" / "linux-amd64" / "locksmith-linux-amd64").write_bytes(b"tampered")
        again = FakeProducer(self.out)
        self.assertEqual(self.run_release(again), {})
        self.assertEqual(again.built, ["linux-amd64"])
        other = FakeProducer(self.out)
        self.assertEqual(L.release(self.out, "f" * 40, SOURCE, other, FakeNotices(self.notices.where, "f" * 40),
                                   log=self.logs.append), {})
        self.assertEqual(len(other.built), 3)


    def test_a_verified_record_without_the_shared_library_list_is_rebuilt(self):
        # AGENT-425 F-007: a record from before the linkage check is unverified, not reused.
        self.run_release(FakeProducer(self.out))
        path = self.out / "targets" / "linux-arm64" / "record.json"
        record = json.loads(path.read_text())
        del record["build"]["shared_libraries"]
        path.write_text(json.dumps(record))
        again = FakeProducer(self.out)
        self.assertEqual(self.run_release(again), {})
        self.assertEqual(again.built, ["linux-arm64"])
        text = (self.out / "assets" / "validation.json").read_text()
        entry = json.loads(text)["assets"]["locksmithd-linux-arm64"]
        self.assertEqual(entry["build"]["shared_libraries"], LIBRARIES["aarch64-unknown-linux-gnu"])
        self.assertTrue(entry["build"]["command"].startswith("env -u AWS_LC_SYS_SYSTEM_DIR "))
        self.assertIn(" AWS_LC_SYS_USE_SYSTEM=0 ", entry["build"]["command"])

    def test_build_command_overrides_inherited_aws_lc_settings(self):
        # AGENT-461: aws-lc-sys reads AWS_LC_SYS_<NAME>_<target> before the generic name, and a
        # SYSTEM_DIR with USE_SYSTEM=0 aborts. Run the command in bash with conflicting inherited
        # settings and a fake cargo that prints its environment: it must see only USE_SYSTEM=0, both levels.
        with tempfile.TemporaryDirectory() as tmp:
            bindir = Path(tmp) / "bin"
            bindir.mkdir()
            fake = bindir / "cargo"
            fake.write_text("#!/bin/sh\nexec env\n")
            fake.chmod(0o755)
            for target in L.TARGETS:
                with self.subTest(target=target.triple):
                    suffix = target.triple.lower().replace("-", "_")
                    env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}",
                           "AWS_LC_SYS_SYSTEM_DIR": "/opt/awslc", f"AWS_LC_SYS_SYSTEM_DIR_{suffix}": "/opt/awslc",
                           "AWS_LC_SYS_USE_SYSTEM": "1", f"AWS_LC_SYS_USE_SYSTEM_{suffix}": "1"}
                    done = subprocess.run(["bash", "-c", L.build_command(target)], env=env,
                                          capture_output=True, text=True, timeout=60, check=True)
                    seen = dict(line.split("=", 1) for line in done.stdout.splitlines()
                                if line.startswith("AWS_LC_SYS_"))
                    self.assertEqual(seen, {"AWS_LC_SYS_USE_SYSTEM": "0", f"AWS_LC_SYS_USE_SYSTEM_{suffix}": "0"})

    def test_capture_script_quotes_every_path(self):
        # Output-derived paths reach a shell; a space or $ in them must not split or expand.
        work = self.out / "odd dir $HOME;x"
        target = next(t for t in L.TARGETS if t.suffix == "linux-amd64")
        built = work / "t" / target.triple / "release"
        built.mkdir(parents=True)
        for role in L.ROLES:
            (built / role).write_text(role)
        pair = f"{work}/pair-{target.suffix}"
        subprocess.run(["bash", "-c", L.capture_script(f"{work}/t", target, pair)], check=True)
        self.assertEqual(sorted(p.name for p in Path(pair).iterdir()), sorted(target.names()))
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), ["odd dir $HOME;x"])

    def test_host_labels_name_the_platform_not_the_host(self):
        # validation.json is a published asset: no host names in it.
        local = L.Local(self.out / "local")
        self.assertEqual(local.label(), f"{platform.system()} {platform.machine()}")
        self.assertNotIn(socket.gethostname().split(".")[0], local.label())
        remote = L.Remote("builder@private-mac.internal", [])
        remote.sh = lambda command, **kw: "Darwin arm64\n" if command == "uname -sm" else ""
        self.assertEqual(remote.label(), "Darwin arm64")

    def test_reused_records_with_host_names_publish_only_the_platform(self):
        # Records from before platform-only labels are still reused; their names must not ship.
        self.assertEqual(self.run_release(FakeProducer(self.out, label="private-builder (Linux x86_64)")), {})
        text = (self.out / "assets" / "validation.json").read_text()
        self.assertNotIn("private-builder", text)
        entry = json.loads(text)["assets"]["locksmith-linux-amd64"]
        self.assertEqual((entry["build_platform"], entry["smoke"]["platform"]), ("Linux x86_64", "Linux x86_64"))
        again = FakeProducer(self.out)
        self.assertEqual(self.run_release(again), {})
        self.assertEqual((again.built, again.verified), ([], []))  # verified binaries kept, not rebuilt
        self.assertNotIn("private-builder", (self.out / "assets" / "validation.json").read_text())

    def test_a_label_that_is_not_a_platform_is_never_published(self):
        for label in ("private-builder", "private-builder.internal (Darwin arm64) extra", "10.0.0.5 (Plan9 mips)"):
            with self.assertRaises(L.Failed, msg=label):
                L.platform_only(label)
        failures = L.produce(self.out, REV, SOURCE, FakeProducer(self.out, label="private-builder"), lambda: None,
                             self.notices, log=self.logs.append)
        self.assertEqual(list(failures), ["assemble"])
        self.assertNotIn("private-builder", failures["assemble"])
        self.assertFalse((self.out / "assets").exists())
        self.assertFalse((self.out / "assets.partial").exists())
        self.assertFalse(list(self.out.rglob("SHA256SUMS")))

    def test_remote_rejects_a_destination_ssh_would_read_as_an_option(self):
        for dest in ("-oProxyCommand=touch pwned", "host", "user@-oX", "user@host cmd"):
            with self.assertRaises(ValueError, msg=dest):
                L.Remote(dest, [])
        with self.assertRaises(SystemExit):
            L.driver_main(["--commit", "HEAD", "--out", str(self.out), "--mac", "-oProxyCommand=touch pwned"])

    def test_remote_work_dir_comes_from_mktemp(self):
        remote, sent = L.Remote("builder@mac", []), []

        def sh(command, **kw):
            sent.append(command)
            return "/tmp/release-local.Ab12Cd34\n"
        remote.sh = sh
        self.assertEqual(remote.make_work(), "/tmp/release-local.Ab12Cd34")
        self.assertEqual(len(sent), 1)
        self.assertIn("mktemp -d", sent[0])
        remote.cleanup()
        self.assertEqual(sent[-1], "rm -rf /tmp/release-local.Ab12Cd34")

    def test_a_notes_failure_leaves_nothing_publishable(self):
        def notes():
            (self.out / "notes.md").write_text("partial")
            raise L.Failed("release notes exited 1")
        failures = L.produce(self.out, REV, SOURCE, FakeProducer(self.out), notes, self.notices, log=self.logs.append)
        self.assertEqual(list(failures), ["release notes"])
        self.assertFalse((self.out / "assets").exists())
        self.assertFalse((self.out / "notes.md").exists())
        self.assertFalse(list(self.out.rglob("SHA256SUMS")))
        self.assertEqual(L.produce(self.out, REV, SOURCE, FakeProducer(self.out), lambda: None, self.notices,
                                   log=self.logs.append), {})
        self.assertTrue((self.out / "assets" / "SHA256SUMS").exists())

    @unittest.skipUnless((platform.system(), platform.machine()) == ("Linux", "x86_64"), "driver runs on x86_64 Linux")
    def test_a_failed_setup_removes_an_earlier_runs_assets(self):
        (self.out / "assets").mkdir()
        (self.out / "assets" / "SHA256SUMS").write_text("from an earlier commit\n")
        (self.out / "notes.md").write_text("earlier notes")
        code = L.driver_main(["--commit", "no-such-revision", "--out", str(self.out), "--mac", "builder@mac"])
        self.assertEqual(code, 1)
        self.assertFalse((self.out / "assets").exists())
        self.assertFalse((self.out / "notes.md").exists())


class Linkage(unittest.TestCase):
    """AGENT-425 F-007: the shared-library reader and the per-target allowlist, on crafted bytes."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def target(self, suffix):
        return next(t for t in L.TARGETS if t.suffix == suffix)

    def write(self, name, data):
        path = self.dir / name
        path.write_bytes(data)
        return path

    def test_an_elf_inside_the_allowlist_is_accepted(self):
        path = self.write("locksmithd-linux-amd64", elf64(["libgcc_s.so.1", "libc.so.6"]))
        self.assertEqual(L.C.shared_libraries(path), ["libgcc_s.so.1", "libc.so.6"])
        self.assertEqual(L.check_linkage(path, self.target("linux-amd64")), ["libgcc_s.so.1", "libc.so.6"])

    def test_an_elf_with_libcrypto_is_refused_by_name(self):
        path = self.write("locksmithd-linux-amd64", elf64(["libc.so.6", "libcrypto.so.3"]))
        with self.assertRaises(L.Failed) as caught:
            L.check_linkage(path, self.target("linux-amd64"))
        self.assertEqual(str(caught.exception),
                         "locksmithd-linux-amd64 links libcrypto.so.3, outside the linux-amd64 allowlist")

    def test_each_target_has_its_own_allowlist(self):
        # libpthread is allowed on arm64 only
        path = self.write("locksmith-linux-arm64", elf64(["libc.so.6", "libpthread.so.0"], machine=183))
        self.assertEqual(L.check_linkage(path, self.target("linux-arm64")), ["libc.so.6", "libpthread.so.0"])
        with self.assertRaises(L.Failed):
            L.check_linkage(path, self.target("linux-amd64"))

    def test_a_static_elf_asks_for_nothing(self):
        self.assertEqual(L.check_linkage(self.write("locksmith-linux-amd64", elf64([])), self.target("linux-amd64")), [])

    def test_a_macho_inside_the_allowlist_is_accepted(self):
        path = self.write("locksmith-darwin-arm64", macho64(
            ["/usr/lib/libSystem.B.dylib", "/System/Library/Frameworks/Security.framework/Versions/A/Security"]))
        self.assertEqual(L.check_linkage(path, self.target("darwin-arm64")),
                         ["/usr/lib/libSystem.B.dylib",
                          "/System/Library/Frameworks/Security.framework/Versions/A/Security"])

    def test_a_macho_with_a_homebrew_libcrypto_is_refused_by_name(self):
        path = self.write("locksmithd-darwin-arm64", macho64(
            ["/usr/lib/libSystem.B.dylib", "/opt/homebrew/opt/aws-lc/lib/libcrypto.dylib"]))
        with self.assertRaises(L.Failed) as caught:
            L.check_linkage(path, self.target("darwin-arm64"))
        self.assertEqual(str(caught.exception), "locksmithd-darwin-arm64 links /opt/homebrew/opt/aws-lc/lib/libcrypto.dylib, "
                                                "outside the darwin-arm64 allowlist")

    def test_weak_and_reexported_dylibs_are_read_too(self):
        for kind in (0x80000018, 0x8000001F):
            path = self.write("locksmith-darwin-arm64", macho64(["/opt/x/libcrypto.dylib"], kind=kind))
            self.assertEqual(L.C.shared_libraries(path), ["/opt/x/libcrypto.dylib"])
            with self.assertRaises(L.Failed):
                L.check_linkage(path, self.target("darwin-arm64"))

    def test_anything_else_raises(self):
        for name, data in (("text", b"#!/bin/sh\necho hi\n"), ("empty", b""), ("short elf", elf64(["libc.so.6"])[:70]),
                           ("fat macho", b"\xca\xfe\xba\xbe" + b"\0" * 60)):
            path = self.write(name, data)
            with self.assertRaises(ValueError, msg=name):
                L.C.shared_libraries(path)
            with self.assertRaises(L.Failed, msg=name):
                L.check_linkage(path, self.target("linux-amd64"))

    def test_a_refused_binary_fails_the_target_and_no_assets(self):
        class Linking(FakeProducer):
            def build_and_smoke(self, target):
                record = super().build_and_smoke(target)
                if target.suffix == "linux-amd64":
                    path = self.out / "targets" / target.suffix / "locksmithd-linux-amd64"
                    path.write_bytes(elf64(["libcrypto.so.3"]))
                    L.check_linkage(path, target)
                return record
        out = self.dir / "out"
        out.mkdir()
        failures = L.release(out, REV, SOURCE, Linking(out), FakeNotices(self.dir / "work"), log=lambda line: None)
        self.assertEqual(list(failures), ["linux-amd64"])
        self.assertIn("libcrypto.so.3", failures["linux-amd64"])
        self.assertFalse((out / "assets").exists())


if __name__ == "__main__":
    unittest.main()
