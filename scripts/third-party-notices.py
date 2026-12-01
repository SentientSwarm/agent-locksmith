#!/usr/bin/env python3
"""Write THIRD-PARTY-NOTICES.txt for the programs a release ships (AGENT-416, ADR-0008).

The file covers every crate that can ship in the three released targets: the
union, over the targets, of the normal-dependency closure of agent-locksmith
in `cargo metadata --locked --offline`. Each crate's license files are copied
byte for byte from its package. A crate with no license file needs an entry in
licenses/overrides.json. The script refuses (exit 1, the crate named on stderr)
a shipped crate it cannot cover, an override for a crate that no longer ships,
and a failed or timed-out `cargo metadata`.

Usage: third-party-notices.py (--out FILE | --check) [--manifest-path Cargo.toml]
Python 3.11+, standard library only. Run it after `cargo fetch --locked`.
"""

import argparse
import hashlib
import json
import os
import signal
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGETS = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "aarch64-apple-darwin")
LICENSE_PREFIXES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT")
DEFAULT_TIMEOUT = 300
RULE = "=" * 78
OVERRIDE_KEYS = {"license_texts", "repo_license", "note"}


class Refusal(Exception):
    """A reason to exit 1 without writing the file."""


def cargo_metadata(cargo: str, manifest: Path, triple: str, timeout: float) -> dict:
    cmd = [
        cargo, "metadata", "--locked", "--offline", "--format-version", "1",
        "--filter-platform", triple, "--manifest-path", str(manifest),
    ]
    # Own process group, so a timeout kills cargo and anything it started.
    try:
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True
        )
    except OSError as e:
        raise Refusal(f"cargo metadata could not run for {triple}: {cargo}: {e.strerror}") from None
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.communicate()
        raise Refusal(f"cargo metadata timed out after {timeout:g}s for {triple}") from None
    if proc.returncode != 0:
        tail = err.decode(errors="replace").strip().splitlines()[-3:]
        raise Refusal(f"cargo metadata failed for {triple}: {' / '.join(tail)}")
    try:
        return json.loads(out)
    except ValueError:
        raise Refusal(f"cargo metadata gave invalid JSON for {triple}") from None


def shipped_packages(metadata: dict) -> tuple[dict, dict]:
    """Return (root package, {id: package}) for the normal-edge closure below the root."""
    root_id = metadata["resolve"]["root"]
    if root_id is None:
        raise Refusal("the manifest is a virtual workspace; give the agent-locksmith Cargo.toml")
    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    seen = {root_id}
    todo = [root_id]
    while todo:
        for dep in nodes[todo.pop()]["deps"]:
            # kind null is a normal edge; "dev" and "build" edges are skipped.
            if any(k["kind"] is None for k in dep["dep_kinds"]) and dep["pkg"] not in seen:
                seen.add(dep["pkg"])
                todo.append(dep["pkg"])
    return packages[root_id], {i: packages[i] for i in seen if i != root_id}


def license_files(pkg: dict) -> list[tuple[str, bytes]]:
    """The package root's LICENSE*, LICENCE*, COPYING*, NOTICE* and COPYRIGHT* files, plus license_file."""
    root = Path(pkg["manifest_path"]).parent
    names = sorted(
        n for n in os.listdir(root)
        if n.upper().startswith(LICENSE_PREFIXES) and (root / n).is_file()
    )
    declared = pkg.get("license_file")
    if declared and Path(declared).as_posix() not in names:
        if not (root / declared).is_file():
            raise Refusal(f"{pkg['name']} {pkg['version']}: license_file {declared} is missing")
        names.append(Path(declared).as_posix())
    return [(n, (root / n).read_bytes()) for n in names]


def load_overrides(path: Path) -> dict:
    try:
        crates = json.loads(path.read_text())["crates"]
    except (OSError, ValueError, KeyError) as e:
        raise Refusal(f"cannot read overrides {path}: {e}") from None
    for name, entry in crates.items():
        if set(entry) - OVERRIDE_KEYS:
            raise Refusal(f"{name}: unknown override keys {sorted(set(entry) - OVERRIDE_KEYS)}")
    return crates


def canonical_text(licenses_dir: Path, license_id: str, who: str) -> bytes:
    try:
        return (licenses_dir / f"{license_id}.txt").read_bytes()
    except OSError:
        raise Refusal(f"{who}: no stored text for license {license_id} in {licenses_dir}") from None


def head_revision(manifest: Path) -> str:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=manifest.parent, capture_output=True, text=True,
            timeout=60, check=True,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        raise Refusal(f"cannot read the git revision of {manifest.parent}") from None
    if len(out) != 40:
        raise Refusal(f"git rev-parse HEAD gave {out!r}, not a full revision")
    return out


class Writer:
    """Accumulates the file. A text already printed is referenced, not printed again."""

    def __init__(self) -> None:
        self.parts: list[bytes] = []
        self.seen: dict[str, str] = {}

    def line(self, text: str = "") -> None:
        self.parts.append(text.encode() + b"\n")

    def section(self, title: str, *facts: str) -> None:
        self.line()
        self.line(RULE)
        self.line(title)
        for fact in facts:
            self.line(fact)
        self.line(RULE)

    def text(self, label: str, data: bytes) -> None:
        digest = hashlib.sha256(data).hexdigest()
        self.line()
        if digest in self.seen:
            self.line(f"--- {label} ---")
            self.line(f"Identical to {self.seen[digest]} (sha256 {digest[:16]}); printed there.")
            return
        self.seen[digest] = label
        self.line(f"--- {label} ---")
        self.parts.append(data if data.endswith(b"\n") else data + b"\n")

    def bytes(self) -> bytes:
        return b"".join(self.parts)


def build(args: argparse.Namespace) -> tuple[bytes, dict]:
    cargo = os.environ.get("CARGO", "cargo")
    manifest = Path(args.manifest_path).resolve()
    overrides = load_overrides(Path(args.overrides))
    licenses_dir = Path(args.licenses_dir)

    crates: dict[str, dict] = {}
    root_pkg = None
    for triple in TARGETS:
        root_pkg, shipped = shipped_packages(cargo_metadata(cargo, manifest, triple, args.timeout))
        crates.update(shipped)
    ordered = sorted(crates.values(), key=lambda p: (p["name"], p["version"], p["id"]))

    stale = sorted(set(overrides) - {p["name"] for p in ordered})
    if stale:
        raise Refusal(f"stale override for {stale[0]}: the crate no longer ships")

    revision = head_revision(manifest)
    repo_license = (manifest.parent / "LICENSE").read_bytes() if (manifest.parent / "LICENSE").is_file() else None
    if repo_license is None:
        raise Refusal(f"{manifest.parent}/LICENSE is missing")

    w = Writer()
    w.line("THIRD-PARTY NOTICES")
    w.line(f"{root_pkg['name']} {root_pkg['version']}, revision {revision}")
    w.line("Targets: " + ", ".join(TARGETS))
    w.line(f"Crates: {len(ordered)}")
    w.line()
    w.line(
        "This file gives the licenses and notices of the third-party code in the programs of this"
    )
    w.line("release: the Rust crates below and the Rust standard library, each text verbatim.")

    w.section(f"{root_pkg['name']}", "License: " + (root_pkg.get("license") or "see LICENSE"))
    w.text(f"{root_pkg['name']}/LICENSE", repo_license)

    w.section(
        "Rust standard library",
        "License: MIT OR Apache-2.0",
        "Copyright (c) The Rust Project Contributors",
    )
    holder = "Copyright (c) The Rust Project Contributors\n\n".encode()
    w.text("Rust standard library: MIT", holder + canonical_text(licenses_dir, "MIT", "Rust standard library"))
    w.text("Rust standard library: Apache-2.0", holder + canonical_text(licenses_dir, "Apache-2.0", "Rust standard library"))

    for pkg in ordered:
        name, ver = pkg["name"], pkg["version"]
        ov = overrides.get(name, {})
        w.section(
            f"{name} {ver}",
            f"License: {pkg.get('license') or '(none declared)'}",
            f"Repository: {pkg.get('repository') or '(none declared)'}",
        )
        if ov.get("note"):
            w.line(f"Note: {ov['note']}")
        files = license_files(pkg)
        for rel, data in files:
            w.text(f"{name}-{ver}/{rel}", data)
        if files:
            continue
        if ov.get("repo_license"):
            w.text(f"{name}-{ver}: the {root_pkg['name']} LICENSE", repo_license)
        elif ov.get("license_texts"):
            authors = ", ".join(pkg.get("authors") or [])
            if not authors:
                raise Refusal(f"{name} {ver}: override needs authors in Cargo.toml for the copyright line")
            for license_id in ov["license_texts"]:
                text = f"Copyright (c) {authors}\n\n".encode() + canonical_text(
                    licenses_dir, license_id, f"{name} {ver}"
                )
                w.text(f"{name}-{ver}: {license_id} (stored text; copyright from Cargo.toml authors)", text)
        else:
            raise Refusal(f"{name} {ver}: no license file in its package and no override in {args.overrides}")

    data = w.bytes()
    summary = {
        "crate_count": len(ordered),
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "revision": revision,
        "targets": list(TARGETS),
    }
    return data, summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", help="write the notices file here")
    mode.add_argument("--check", action="store_true", help="run everything but write nothing")
    ap.add_argument("--manifest-path", default=str(ROOT / "Cargo.toml"))
    ap.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="seconds per cargo metadata call")
    ap.add_argument("--overrides", default=str(ROOT / "licenses" / "overrides.json"))
    ap.add_argument("--licenses-dir", default=str(ROOT / "licenses"))
    args = ap.parse_args(argv)
    try:
        data, summary = build(args)
        if args.out:
            out = Path(args.out)
            out.parent.mkdir(parents=True, exist_ok=True)
            tmp = out.with_name(out.name + ".partial")
            tmp.write_bytes(data)
            os.replace(tmp, out)
            summary["file"] = str(out)
    except Refusal as e:
        print(f"third-party-notices: refused: {e}", file=sys.stderr)
        return 1
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
