# ADR-0008: Allow permissive dependency licenses only, and ship third-party notices with every release

Status: Accepted  
Date: 2026-11-30

## Context

The release binaries `locksmith` and `locksmithd` link about 250 third-party Rust
crates statically. The notices list 289, because they over-include. The binaries also contain the C code of aws-lc and ring, and the Rust
standard library. MIT, Apache-2.0, BSD-3-Clause, ISC and Unicode-3.0 require their
copyright and license notices to travel with a binary distribution.

Before 3.0.1, nothing met that requirement and nothing checked it. The 3.0.0
release assets carry no notices. No tool checked dependency licenses, so a copyleft
crate could have entered the graph unnoticed. Contributors had no policy to read.

Three more facts shape the decision:

- Every crate in the shipped graph has a permissive option today. Each `OR`
  expression offers at least one license from the allow list below.
- Two shipped crates have no license file in their package: `asn1-rs-impl` and
  Locksmith's own `locksmith-mcp-transport`. Some packages keep license files below
  their root, such as `ring`'s once_cell polyfill and `crc-catalog`'s `LICENSES/`.
- The rmcp SDK is vendored and patched in four files. Apache-2.0 section 4(b)
  requires a notice of the change in each modified file.

## Decision

**One policy file, checked by cargo-deny.** `deny.toml` at the repository root holds
the policy. `cargo-deny` 0.21.0 enforces it with `licenses`, `bans` and `sources`.
Version 0.22.x needs Rust 1.95, which the tested 1.94.0 lacks, so CI pins 0.21.0.

**Thirteen licenses are allowed.** The allow list holds MIT, Apache-2.0,
Apache-2.0 WITH LLVM-exception, BSD-2-Clause, BSD-3-Clause, ISC, Unicode-3.0, Zlib,
CC0-1.0, Unlicense, MIT-0, CDLA-Permissive-2.0 and BSL-1.0. A crate passes when its
license expression can be satisfied from this list. Copyleft licenses are never on
it: GPL, LGPL, AGPL, MPL, EPL and CDDL. Adding any license needs an amendment to
this ADR in the same commit as the `deny.toml` change. A copyleft license needs a
new ADR that says why the project accepts it.

**The policy covers the whole resolve for the three shipped targets.** `deny.toml`
limits the graph to `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` and
`aarch64-apple-darwin`. It includes dev-dependencies, so it is stricter than what
ships. A dev-only copyleft crate would need an explicit decision before it could
become a shipped dependency.

**Crates come from crates.io only.** `deny.toml` denies other registries and git
dependencies. The root package sets `publish = false`, which states a fact: the
crate is not on crates.io. That lets cargo-deny accept the path dependency on
`locksmith-mcp-transport` through `allow-wildcard-paths`. Duplicate crate versions
are allowed. Removing them is separate work.

**One notices file per release.** `scripts/third-party-notices.py` writes
`THIRD-PARTY-NOTICES.txt` from the commit's `Cargo.lock`. The file covers the union,
over the three targets, of the normal-dependency closure of agent-locksmith. It is
generated at release time and never committed. Over-including is harmless, so the
script uses `cargo metadata` dependency edges and does not emulate feature
resolution. For each crate, the script copies its license files byte for byte from
anywhere in the package: files named `LICENSE*`, `LICENCE*`, `COPYING*`, `NOTICE*` or
`COPYRIGHT*`, and every file under a `LICENSES/` directory. A subdirectory with its
own `Cargo.toml` is a separate package and gets its own section. It does no license
matching. Identical texts print once and later
sections refer to them.

**Crates without a license file need an override.** `licenses/overrides.json` names
the license texts, or the repository license, for a crate that ships none. The script
refuses a shipped crate it cannot cover. It also refuses an override for a crate
that no longer ships, and a stored-text override for a crate with its own files.

**The Rust standard library has its own section.** It is compiled into every binary
but is not in `Cargo.lock`. The section gives "Copyright (c) The Rust Project
Contributors" under MIT OR Apache-2.0, with the texts from `licenses/MIT.txt` and
`licenses/Apache-2.0.txt`. It then carries the toolchain's own library copyright
report, `share/doc/rust/COPYRIGHT-library.html` in the `rustc --print sysroot`
directory, converted to text. The report lists the library's exceptions, such as the
Unicode-3.0 data tables, and its out-of-tree dependencies with their notices. The
license texts the report names follow, from its `licenses/` directory. Releases run
the script on the pinned toolchain, so the report matches the compiler.

**Vendored code gets modified-file notices.** The vendored rmcp 3.7.0 is
Apache-2.0. Its own LICENSE text goes into the notices verbatim. Each of the four
patched files starts with a `// Modified by the agent-locksmith contributors: ...`
line. The line is part of `crates/mcp-transport/vendor/ownership.patch`, so
`vendor/check.py` still proves that only those four files differ from upstream. The
notices entry for rmcp points to the patch.

**The asset set is nine files.** `scripts/release-local.py` runs the notices script
and ships the result as a seventh asset next to the six binaries.
`SHA256SUMS` lists it, which makes seven lines. `validation.json` gains a
`third_party_notices` object with the file name, hash, revision, targets, crate count
and generator. `scripts/release-notes.py` refuses an asset set without a notices file
that matches the run's revision. `scripts/verify-build.py` is unchanged. It checks
the identity of an executable pair, and the notices have no build identity.

**Out of scope.**

- Python test dependencies (`qa/requirements.txt`, `tests/native_process/requirements.txt`)
  and `dist/` get no license check. Developers install the Python packages for tests
  and never redistribute them. `dist/edge` and `dist/inspector` import only the
  standard library and their own modules.
- Model weights are not shipped, so no notice covers them.
- Advisories are not gated. The RustSec database comes from the network, and its
  answer changes daily for an unchanged commit. A gate would block `main` on work
  that has nothing to do with licenses. Advisories are tracked outside this
  repository.
- The dormant GitHub Actions release path (`release.yml`) does not produce the
  notices. Its asset check already fails for this asset set, so it cannot publish.
  It must produce the notices when it returns.
- This ADR records the project's reading of each license's stated terms. It is not
  legal advice.

## Consequences

**When `cargo-deny` fails**, read the crate and license it names. Run this from the
repository root:

```sh
"$HOME/.cache/locksmith-tools/cargo-deny-0.21.0/bin/cargo-deny" --locked check licenses bans sources
```

Prefer a different dependency, or a version whose license is on the list. Amend this
ADR and `deny.toml` together only when the license is permissive and the project
accepts it.

**When the notices check fails**, the message names a shipped crate with no license
file. Run `cargo fetch --locked` first, then the check:

```sh
cargo fetch --locked
python3 -B scripts/third-party-notices.py --check
```

Add an entry for the crate to `licenses/overrides.json`. Use the crate's declared
license, and check its repository for the license text.

**To generate the file by hand**, write it outside the source tree:

```sh
python3 -B scripts/third-party-notices.py --out /tmp/THIRD-PARTY-NOTICES.txt
```

**Both checks run in local CI.** The `test` job of `ci.yml` runs them, and
`scripts/ci-local.py` emulates that job. Run both before landing a dependency
change; full local CI runs them too.

**Releases carry the notices.** A 3.0.1 or later release has nine files: six
binaries, `THIRD-PARTY-NOTICES.txt`, `SHA256SUMS` and `validation.json`. A
downloader verifies the notices with `shasum -a 256 -c SHA256SUMS`. 3.0.0 has none.

**Intel Mac users build from source.** No Intel Mac (darwin-amd64) binary ships, so
those users get nothing from a release. They build from source and regenerate the
notices from their tree with the command above. The file is the same for every target.

**Costs.** Every dependency change now runs two more checks. A new crate without a
license file in its package needs a hand-written override. Notices grow with the
dependency graph: 289 crates and the standard library report, about 1.3 MB, at the
time of writing.

## Alternatives considered

- **A hand-written check over `cargo metadata`.** Rejected: `cargo-deny` already checks
  licenses, bans and sources. It is free under MIT or Apache-2.0, runs offline for those
  checks, and took about a second when measured.
- **`cargo-about` to generate the notices.** Rejected: its default output, when measured, left
  out aws-lc-sys's `LICENSE` with its OpenSSL and BoringSSL notices. It also left out other
  license files that the crate packages carry, such as chrono's `LICENSE.txt` and parking's
  `LICENSE-THIRD-PARTY`. It replaced rmcp's own LICENSE
  with the stock Apache text, and printed a placeholder for crates without a license file.
  Fixing that needs clarifications kept by hand. Copying each crate's files verbatim needs no
  license matching.
- **Committing the notices and embedding them in the binaries, behind a `--licenses` flag.**
  Rejected for now: shipping the file with each release meets the notice requirement.
  Embedding means committing a large generated file that every lockfile change must
  refresh, and adding a flag to both binaries.
