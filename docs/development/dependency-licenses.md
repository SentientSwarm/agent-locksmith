# Dependency licenses

Locksmith allows permissive dependency licenses only, and every release ships a
third-party notices file. [ADR-0008](../adr/0008-dependency-license-policy.md) records the
policy and the reasons. This page shows how to run the two checks and what to do when one fails.

## What the policy allows

`deny.toml` lists the allowed licenses. A crate passes when its license expression can be satisfied from that list.
Copyleft licenses are never allowed. Registry crates come from crates.io only, and git dependencies are refused.

## Install the checker

CI pins cargo-deny 0.21.0. Version 0.22.x needs a newer compiler than the tested Rust 1.94.0.

Install it into a versioned directory, never globally:

```sh
tools="$HOME/.cache/locksmith-tools/cargo-deny-0.21.0"
test -x "$tools/bin/cargo-deny" || cargo +1.94.0 install --locked --root "$tools" cargo-deny@0.21.0
"$tools/bin/cargo-deny" --version
```

The first install builds from source and takes a minute or two.

## Run the checks

Run both from the repository root, with network access for the crate downloads. Run them after any change to `Cargo.toml`, `Cargo.lock` or `deny.toml`.

1. Fetch the crate sources once.

   ```sh
   cargo +1.94.0 fetch --locked
   ```

2. Check the license policy, bans and sources.

   ```sh
   "$HOME/.cache/locksmith-tools/cargo-deny-0.21.0/bin/cargo-deny" --locked check licenses bans sources
   ```

3. Check that every shipped crate has notice text.

   ```sh
   python3 -B scripts/third-party-notices.py --check
   ```

Each command exits 0 on success. The `test` job of `ci.yml` runs steps 2 and 3, and
[local CI](local-ci.md) emulates that job.

## Generate the notices

Write the file outside the source tree. The file is generated at release time and never committed.

```sh
python3 -B scripts/third-party-notices.py --out /tmp/THIRD-PARTY-NOTICES.txt
```

The command prints the crate count, size, hash and revision as JSON. The file is the same for every target.

## When the license check fails

`cargo-deny` exits 4 and names the crate and the license it rejected.
For example, the error reads `failed to satisfy license requirements`.

1. Read the crate and license in the error.
2. Look for a permissive option in the crate's license expression.
3. Otherwise, switch to a version or a dependency with an allowed license.
4. Amend ADR-0008 and `deny.toml` in one commit only when the license is permissive and the project accepts it.

A copyleft license needs a new ADR that says why the project accepts it.

## When a crate has no license file

The notices check exits 1 and prints `no license file in its package and no override`, with the crate name.
Cargo packages for these crates carry no license text, so the script has nothing to copy.

1. Read the crate's `license` and `authors` fields in its `Cargo.toml`.
2. Add an entry for the crate to `licenses/overrides.json`.
3. Name the license texts, such as `"license_texts": ["MIT", "Apache-2.0"]`, or set `"repo_license": true` for Locksmith's own crates.
4. Run the notices check again.

An override applies only when the package ships no license file. The script looks for license files at any depth and under `LICENSES/`, and refuses a `license_texts` override for a crate that has them. It takes the copyright line from the crate's `authors`. When the crate declares none, it uses an `"authors"` list in the override, so name the holder from the repository's license file. It refuses when both are empty.

Only `licenses/MIT.txt` and `licenses/Apache-2.0.txt` exist. For another license, add `licenses/<id>.txt` first. The script also refuses an override for a crate that no longer ships, so delete stale entries.

## Releases

A release carries nine files, including `THIRD-PARTY-NOTICES.txt`. See [Building and publishing a release](branching.md#building-and-publishing-a-release).
