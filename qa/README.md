# Locksmith QA: smoke and UAT

Black-box qualification of Locksmith as users run it. Cases drive the real
`locksmith` and `locksmithd` binaries through the CLI and HTTP only; they never
import Locksmith code or write its database to set up state. The cargo test
suite stays the unit and integration layer.

## Run

```sh
cargo +1.94.0 build --locked --release --bins
uv venv --python 3.13 .qa-venv
uv pip install --python .qa-venv/bin/python -r qa/requirements.txt
.qa-venv/bin/python qa/run.py --bins target/release --mode pr --out /path/to/new/evidence-dir
```

`--out` must not exist. `-k EXPR` selects cases with pytest's filter and marks
the run `release_ready: false`. Harness self-tests:
`QA_BINS=target/release .qa-venv/bin/python -m pytest -c qa/pytest.ini qa/tests`.

## What a run does

1. Checks `qa/surface.yaml` against the source: every route literal in `src/`
   and every `locksmith` leaf command must have an entry, and every entry must
   exist. A mismatch fails the run. An entry's `source.also` lists further
   literals in the same file that are the same endpoint's degenerate forms
   (`/skill/` is `/skill/{name}` with an empty name); its cases cover them.
2. Starts target T1 in a short-lived temporary directory: the shipped reference
   API (`examples/http-account-service.py`) as the upstream, a freshly minted
   operator, and `locksmithd` with a minimal config.
3. Runs the cases under `qa/smoke/`.
4. Maps results onto the contract, applies the gate, scans the evidence bundle
   for secrets and writes the report.

## Statuses and gate

Each case ends `PASS`, `FAIL`, `NOT_EXERCISED` or `NOT_APPLICABLE`. Skipped,
deselected or never-run cases are `NOT_EXERCISED`; nothing absent reads as a
pass.

| Mode | Fails on |
|---|---|
| `pr` | any FAIL, a contract mismatch, a per-area floor not met, a redaction hit, zero cases |
| `release` | all of the above, plus any NOT_EXERCISED case or contract entry |

Before a release, run the release gate through `scripts/release-gate.py --bins <dir> --out <dir>`: it also checks that the bundle is release-ready, ran on a clean tree, and names the commit the binaries report.

A contract entry is exercised only when a passing positive case covers it and
passing refusal cases produce every refusal code the entry lists.

Entry fields beyond `refusals`:

- `fault_refusals`: documented codes reachable only with an injected fault or a
  race (`fault_reason` says which). They do not hold back PR coverage, are
  listed in the manifest as `fault_only_unexercised`, and fail a release run
  until a case produces them or an owner-approved known gap covers them.
- `audit_causes`: reasons that appear only in audit rows, not on the wire.
- `not_product`: compiled test fixtures; always NOT_APPLICABLE.

Areas and their files: `AGT` agent listener and proxy, `ADM` admin socket
operator and agent self-service, `CAT` catalog, custody and definitions,
`TLS` mTLS, revocation, admin HTTPS and the bootstrap listener, `NAT` native
MCP, `OAU` OAuth custody and consent, `DMN` daemon behaviours and offline CLI.
Area fakes live in `qa/fakes/<area>_*.py`; `qa/fakes/pki.py` is shared.

## Writing a case

```python
@pytest.mark.case("SMK-PROXY-004", area="PROXY", kind="refusal",
                  covers=["agent.ANY./api/{tool_name}/{*path}"], codes=["tool_not_allowed"])
def test_unallowlisted_tool_is_403(t1, caller):
    ...
```

- IDs: `SMK-<AREA>-<nnn>` for smoke, `UAT-<persona>-<journey>-CP<n>` for UAT.
- `kind`: `positive`, `refusal` or `corner`. `covers` names contract entry IDs.
  `codes` lists the refusal codes the case asserts.
- A case encodes the documented promise. When product and docs disagree the
  case fails and a ticket decides which one changes; never edit a case or a
  doc to make a failure pass.
- Cite the promise by heading, as `docs/reference/cli-reference.md#exit-codes`,
  not by line number: line citations drift with every edit above them.
  `qa/tests/test_doc_citations.py` fails on a line citation to a living doc and
  on an anchor that names no heading. The frozen `docs/archive/` keeps its line
  citations.
- Assert zero dispatch for refusals with `t1.upstream_counts()`.

## Docs lint

`qa/tests/test_docs_lint.py` keeps the public docs and skills honest. Run
`python qa/tests/test_docs_lint.py` for a report without pytest.

- **Links.** Every relative link in `docs/` (not the archive), `skills/`,
  `README.md` and the newest `CHANGELOG.md` section names an existing file and
  heading (or `<a id>`). A broken link gets no exception.
- **Private context.** The same files plus `examples/` and `seed/` hold no
  bare private IPv4 address, no `.internal`, `.lan`, `.home.arpa` or `.corp`
  hostname, and no email outside `example.com`, `.org` or `.net`. Set
  `LOCKSMITH_PRIVATE_TERMS_FILE` to a file of regexes, one per line, to refuse
  more; keep that file outside the repo. A false positive gets a file plus
  pattern entry in `PRIVATE_EXCEPTIONS`, with its reason.
- **Style**, on the pages listed in `STYLED`: a numbered step or a `Step N/M`
  line is 20 words or fewer, and a prose sentence 25 or fewer. A word in the
  Avoid column of [the glossary](../docs/reference/glossary.md) is flagged
  outside backticks. A new page opts in by joining `STYLED`.

Each rule has a single-fault fixture under `qa/tests/fixtures/docs_lint/`.

## Evidence

The bundle holds `manifest.json` (commit, tree state, mode, both binaries'
`--build-info`, counts), `results.json`, `report.md` and per-case transcripts
under `cases/<ID>/`. Transcripts pass through redaction first: the operator
token, every secret-named field in CLI output, the synthetic credentials and
the work directory path are registered as canaries. The final scan also looks
for token, bearer, argon2, private-key and OAuth code/state shapes; any hit
fails the run. Never put real tokens, auth URLs, secret-store contents,
provider payloads or private host details into evidence.

## Known gaps and waivers

A contract entry may be listed under `known_gaps` with a reason, a ticket, an
expiry at most 30 days out and the owner's approval; while unexpired it reports
`NOT_APPLICABLE`. Only the owner approves a known gap or waiver. Changes land on
`main` without pull requests, so the approval is recorded on the gap itself, in
`approved` (who approved it, and when).

A gap with a `code` covers only that one fault-only code of the entry, and
the code must be in the entry's `fault_refusals`. The entry's own coverage
still counts: its positive case and its ordinary refusal codes are still
required. A release run lists each covered code as `NOT_APPLICABLE` with the
gap's ticket, expiry and reason, in the run output, `manifest.json`
(`fault_only_known_gaps`) and `report.md`. Loading the contract fails if a gap
names an unknown entry or code, repeats another gap, lacks a field or leaves
`reason`, `ticket` or `approved` empty, or expires more than 30 days from today.

```yaml
known_gaps:
- id: agent.ANY./mcp/{name}
  code: session_closed
  reason: reachable only in a race between admission and use; no fault-injection build yet
  ticket: AGENT-227
  expires: 2026-12-24
  approved: the owner, 2026-11-24
```

A gap with a `code` covers only that one fault-only code of the entry, and
the code must be in the entry's `fault_refusals`. The entry's own coverage
still counts: its positive case and its ordinary refusal codes are still
required. A release run lists each covered code as `NOT_APPLICABLE` with the
gap's ticket, expiry and reason, in the run output, `manifest.json`
(`fault_only_known_gaps`) and `report.md`. Loading the contract fails if a gap
names an unknown entry or code, repeats another gap, or expires more than 30
days from today.

```yaml
known_gaps:
- id: agent.ANY./mcp/{name}
  code: session_closed
  reason: reachable only in a race between admission and use; no fault-injection build yet
  ticket: AGENT-227
  expires: 2026-12-24
```

## UAT

The executable pages are the UAT script. They are every page of the user
guide (`docs/guide/*.md`) plus these, listed in `EXTRA` in
`qa/harness/uat.py`:

- `docs/services/github.md`, `docs/services/slack.md`, `docs/services/linear.md`
- `docs/agents/quickstart.md`
- `skills/locksmith-github/SKILL.md`, `skills/locksmith-slack/SKILL.md`,
  `skills/locksmith-linear/SKILL.md`

A listed page that doesn't exist yet is skipped; any other page is not
executable, however it is marked. A shell block after
`<!-- uat:step NAME -->` runs verbatim; `<!-- uat:step NAME bg -->`
starts a long-running process. Each `qa/uat/test_NN_*.py` module drives one
page in order and asserts checkpoints `UAT-<persona>-<journey>-CP<n>`
(personas: OPR operator, AGT agent developer, OWN account owner, AUD
auditor). Once a checkpoint fails, the rest of that journey reports
NOT_EXERCISED.

```sh
.qa-venv/bin/python qa/run.py --suite uat --bins target/release --out /path/to/new/dir
```

Each journey runs with a fresh `HOME` under `/tmp`, the binaries under test
first on `PATH`, and its ports pinned free through env names the page reads
with `${NAME:-default}`. A module's `PAGE` is a file name for a guide page,
or a repo-relative path for any other executable page
(`PAGE = "docs/services/github.md"`). Every executed step yields a transcript and a
terminal figure (SVG, drawn from redacted text). Consent journeys add
browser screenshots taken with installed Chrome through Playwright.

The run fails when a marked step on any executable page never ran, or when a
guide page references a figure the run did not produce. Figures are optional
outside `docs/guide/`: those pages are not checked for figures, and
`--publish-figures` writes only `docs/guide/img/`. The bundle's `guide/`
holds every executable page under its repo-relative path (guide pages
rendered with that run's figures), plus `NOT-EXECUTED.md`, which lists each
page's unmarked shell blocks. `--publish-figures` refreshes `docs/guide/img/`
from a passing run. Values that appear literally in the guide, such as the synthetic demo
accounts, are not treated as secrets.
