#!/usr/bin/env python3
"""Check a validated release asset set and write its notes from CHANGELOG.md.

The assets are the CLI and daemon for each shipped platform (Linux amd64 and
arm64, macOS arm64), THIRD-PARTY-NOTICES.txt, SHA256SUMS and validation.json.
A tag must name the Cargo version, every checksum must match, and the notices
must be for this run's revision (AGENT-416, ADR-0008). Exit 1 refuses with a
reason.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

import tomllib

ROOT = Path(__file__).resolve().parents[1]
# darwin-amd64 is not shipped from 3.0.0: Intel Macs build from source.
SUFFIXES = ["linux-amd64", "linux-arm64", "darwin-arm64"]
BINARIES = sorted(
    f"{role}-{s}" for role in ("locksmith", "locksmithd") for s in SUFFIXES
)
NOTICES = "THIRD-PARTY-NOTICES.txt"
LISTED = sorted([*BINARIES, NOTICES])  # what SHA256SUMS covers
EXPECTED = set(LISTED) | {"SHA256SUMS", "validation.json"}
# Line 2 of the notices header, written by scripts/third-party-notices.py.
NOTICES_REVISION = re.compile(r"\S+ \S+, revision ([0-9a-f]{40})")


def version(root: Path) -> str:
    return tomllib.loads((root / "Cargo.toml").read_text())["package"]["version"]


def check_ref(ref: str, cargo_version: str) -> None:
    if ref.startswith("refs/tags/") and ref != f"refs/tags/v{cargo_version}":
        raise ValueError(
            f"tag {ref.removeprefix('refs/tags/')} does not name Cargo version {cargo_version}"
        )


def check_assets(assets: Path, cargo_version: str, revision: str) -> None:
    present = {p.name for p in assets.iterdir()}
    if present != EXPECTED:
        raise ValueError(
            f"asset set differs: missing {sorted(EXPECTED - present)}, extra {sorted(present - EXPECTED)}"
        )
    sums = {}
    for line in (assets / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split("  ", 1)
        sums[name] = digest
    if set(sums) != set(LISTED):
        raise ValueError(f"SHA256SUMS does not list exactly the six binaries and {NOTICES}")
    for name, digest in sums.items():
        if hashlib.sha256((assets / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"{name} does not match SHA256SUMS")
    validation = json.loads((assets / "validation.json").read_text())
    source = validation["source"]
    if source["version"] != cargo_version:
        raise ValueError(
            f"validated version {source['version']} is not Cargo version {cargo_version}"
        )
    if source["revision"] != revision:
        raise ValueError(f"validated revision {source['revision']} is not this run's {revision}")
    check_notices(assets, validation, sums[NOTICES], revision)


def check_notices(assets: Path, validation: dict, digest: str, revision: str) -> None:
    """The notices are this run's: header, validation.json and SHA256SUMS agree."""
    header = (assets / NOTICES).read_bytes()[:512].decode(errors="replace").splitlines()
    found = NOTICES_REVISION.fullmatch(header[1]) if len(header) > 1 else None
    if not found:
        raise ValueError(f"{NOTICES} has no revision in its header")
    if found.group(1) != revision:
        raise ValueError(f"{NOTICES} is for revision {found.group(1)}, not this run's {revision}")
    record = validation.get("third_party_notices")
    if not isinstance(record, dict):
        raise ValueError("validation.json has no third_party_notices record")
    if record.get("file") != NOTICES or record.get("sha256") != digest:
        raise ValueError(f"validation.json third_party_notices does not match {NOTICES} in SHA256SUMS")
    if record.get("revision") != revision:
        raise ValueError(
            f"validation.json third_party_notices revision {record.get('revision')} is not this run's {revision}"
        )


def changelog_section(text: str, cargo_version: str) -> str:
    match = re.search(
        rf"^## {re.escape(cargo_version)}\n(.*?)(?=^## |\Z)", text, re.MULTILINE | re.DOTALL
    )
    body = match.group(1).strip() if match else ""
    if not body:
        raise ValueError(f"CHANGELOG.md has no section for {cargo_version}")
    return body


def notes(body: str) -> str:
    return (
        f"{body}\n\n## Assets\n\n"
        "There are programs for Linux amd64 (`linux-amd64`), Linux arm64 "
        "(`linux-arm64`) and macOS on Apple silicon (`darwin-arm64`). Each platform "
        "has two: `locksmithd` (the daemon) and `locksmith` (the CLI). On an Intel "
        "Mac, build from source with `cargo +1.94.0 build --locked --release --bins`. "
        "All six were built with Rust 1.94.0 and `--locked` and smoke-tested before "
        "upload, linux-arm64 under qemu-user and the others natively. Check a download with "
        "`shasum -a 256 -c SHA256SUMS --ignore-missing`; `validation.json` records "
        "the source revision and how each binary was built and tested. "
        "`THIRD-PARTY-NOTICES.txt` carries the licenses and notices of the third-party "
        "code in the programs.\n"
    )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets", type=Path, required=True)
    parser.add_argument("--ref", required=True, help="GITHUB_REF of the run")
    parser.add_argument("--revision", required=True, help="GITHUB_SHA of the run")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        cargo_version = version(ROOT)
        check_ref(args.ref, cargo_version)
        check_assets(args.assets, cargo_version, args.revision)
        args.out.write_text(
            notes(changelog_section((ROOT / "CHANGELOG.md").read_text(), cargo_version))
        )
    except (ValueError, OSError, KeyError) as error:
        print(f"release refused: {error}", file=sys.stderr)
        return 1
    print(
        f"release {cargo_version}: {len(BINARIES)} binaries and {NOTICES} checked, notes in {args.out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
