"""Mechanical rules for docs/architecture.md (AGENT-465).

The architecture document follows the arc42 template and pins itself to one
commit. A reviewer can't see by eye that a heading moved, an ADR is missing
from the index, a citation points past the end of a file or a diagram node
lost its C4 label, so these tests do. They check form only: whether the
prose is true is the fresh architecture check's job.

Set LOCKSMITH_ARCHITECTURE_DOC to check another copy of the document; links
and the ADR directory still resolve against this checkout's docs/.
"""

import os
import re
import subprocess
from functools import lru_cache
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
ADR_DIR = DOCS / "adr"
DOC = Path(os.environ.get("LOCKSMITH_ARCHITECTURE_DOC") or DOCS / "architecture.md")

SECTIONS = [
    "1. Introduction and goals",
    "2. Constraints",
    "3. Context and scope",
    "4. Solution strategy",
    "5. Building block view",
    "6. Runtime view",
    "7. Deployment view",
    "8. Crosscutting concepts",
    "9. Architecture decisions",
    "10. Quality requirements",
    "11. Risks and technical debt",
    "12. Glossary",
]
AFTER_SECTIONS = "Not yet documented"
FRONT_KEYS = ["system", "template", "status", "describes", "owner", "decisions"]
DESCRIBES = re.compile(r"SentientSwarm/agent-locksmith@([0-9a-f]{7,40})")
C4_MARKERS = ("[Person]", "[Software System]", "[Software System, external]", "[Container:")

FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})(.*)$")
H2 = re.compile(r"^## (.+?)\s*$")


def git(*args):
    return subprocess.run(
        ["git", "-C", str(ROOT), *args], capture_output=True, timeout=60
    )


@lru_cache(maxsize=None)
def document():
    """The parsed document: front matter, h2 sections and fenced blocks."""
    lines = DOC.read_text().splitlines()
    front, body_from = {}, 0
    if lines and lines[0].strip() == "---":
        for i, line in enumerate(lines[1:], 1):
            if line.strip() == "---":
                body_from = i + 1
                break
            key, sep, value = line.partition(":")
            if sep:
                front[key.strip()] = value.strip().strip("\"'")
    headings, blocks, prose = [], [], []
    title, marker, info, held = None, None, "", []
    for line in lines[body_from:]:
        m = FENCE.match(line)
        if marker is None:
            if m:
                marker, info, held = m.group(1), m.group(2).strip(), []
                continue
            h = H2.match(line)
            if h:
                title = h.group(1)
                headings.append(title)
            prose.append(line)
        elif m and m.group(1)[0] == marker[0] and len(m.group(1)) >= len(marker) and not m.group(2).strip():
            blocks.append((title, info, held))
            marker = None
        else:
            held.append(line)
    return {"front": front, "headings": headings, "blocks": blocks, "prose": prose}


def section_blocks(title, language):
    return [
        held
        for owner, info, held in document()["blocks"]
        if owner == title and info.split()[:1] == [language]
    ]


def section_prose(title):
    out, inside = [], False
    for line in document()["prose"]:
        h = H2.match(line)
        if h:
            inside = h.group(1) == title
        elif inside:
            out.append(line)
    return out


def pinned_sha():
    m = DESCRIBES.fullmatch(document()["front"].get("describes", ""))
    if not m:
        return None
    sha = m.group(1)
    return sha if git("cat-file", "-e", f"{sha}^{{commit}}").returncode == 0 else None


def test_sections_are_the_twelve_arc42_headings_in_order():
    got = document()["headings"][: len(SECTIONS) + 1]
    assert got == SECTIONS + [AFTER_SECTIONS], (
        "the first level-2 headings must be the arc42 sections in order, then "
        f"{AFTER_SECTIONS!r}; got {got}"
    )


def test_front_matter_names_the_commit_the_document_describes():
    front = document()["front"]
    missing = [k for k in FRONT_KEYS if not front.get(k)]
    assert not missing, f"front matter lacks {missing}"
    m = DESCRIBES.fullmatch(front["describes"])
    assert m, f"describes must read SentientSwarm/agent-locksmith@<sha>, got {front['describes']!r}"
    assert pinned_sha(), f"describes names {m.group(1)}, which is not a commit in this repository"
    assert (ROOT / front["decisions"]).is_dir(), f"decisions {front['decisions']!r} is not a directory"


def test_adr_index_lists_every_adr_file_and_every_link_resolves():
    rows = [l for l in section_prose("9. Architecture decisions") if l.lstrip().startswith("|")]
    link = re.compile(r"\]\((?:\./)?adr/([^)#\s]+)(?:#[^)]*)?\)")
    indexed = {name for row in rows for name in link.findall(row)}
    on_disk = {p.name for p in ADR_DIR.glob("*.md")}
    problems = [f"{n} has no row in section 9" for n in sorted(on_disk - indexed)]
    every = {name for l in section_prose("9. Architecture decisions") for name in link.findall(l)}
    problems += [f"section 9 links adr/{n}, which does not exist" for n in sorted(every - on_disk)]
    assert not problems, "\n".join(problems)


# A citation is a backticked path, a colon, a line number and an optional end.
CITATION = re.compile(r"(?<![\w/.-])([A-Za-z0-9_][A-Za-z0-9_./-]*):(\d+)(?:-(\d+))?(?!\d)")
OTHER_COMMIT = re.compile(r"@([0-9a-f]{7,40})(?![0-9A-Za-z])")
LIST_ITEM = re.compile(r"^\s*(?:[-*+]|\d+\.)\s")
SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z`\[(*_])")


def sentences():
    """Prose outside fenced blocks, one string per sentence, a table row at a time."""
    block = []

    def flush():
        text = " ".join(block).strip()
        block.clear()
        return SENTENCE_END.split(text) if text else []

    for line in document()["prose"]:
        starts = (
            not line.strip()
            or line.startswith(("#", "|"))
            or LIST_ITEM.match(line)
        )
        if starts:
            yield from flush()
        if line.strip():
            block.append(line)
        if line.startswith(("#", "|")):
            yield from flush()
    yield from flush()


def line_count(sha, path):
    got = git("cat-file", "blob", f"{sha}:{path}")
    if got.returncode != 0:
        return None
    data = got.stdout
    return data.count(b"\n") + (1 if data and not data.endswith(b"\n") else 0)


def test_file_line_citations_resolve_at_the_pinned_commit():
    sha = pinned_sha()
    if not sha:
        pytest.skip("describes does not name a commit; the front matter test reports it")
    here = set(git("ls-files").stdout.decode().splitlines())
    there = set(git("ls-tree", "-r", "--name-only", sha).stdout.decode().splitlines())
    tops = {p.split("/")[0] for p in here | there if "/" in p}
    problems, seen = [], 0
    for sentence in sentences():
        other = [c for c in OTHER_COMMIT.findall(sentence) if not sha.startswith(c) and not c.startswith(sha)]
        if other:
            continue
        for span in re.findall(r"`([^`]+)`", sentence):
            for path, first, last in CITATION.findall(span):
                if path not in here | there and not ("/" in path and path.split("/")[0] in tops):
                    continue
                seen += 1
                cite = f"{path}:{first}" + (f"-{last}" if last else "")
                n = line_count(sha, path)
                end = int(last or first)
                if n is None:
                    problems.append(f"{cite}: {path} does not exist at {sha}")
                elif int(first) < 1 or (last and int(last) < int(first)):
                    problems.append(f"{cite}: not a valid line range")
                elif end > n:
                    problems.append(f"{cite}: {path} has {n} lines at {sha}")
    assert not problems, "\n".join(problems)
    assert seen, "the document cites no file:line at all; the check would pass for nothing"


NODE = re.compile(
    r"""(?P<id>[A-Za-z_]\w*)\s*(?:\[\(|\(\[|\(\(|\[\[|\[|\(|\{)\s*
        (?:"(?P<quoted>[^"]*)"|(?P<bare>[^"\[\]()}{]+?))\s*
        (?:\]\)|\)\]|\)\)|\]\]|\]|\)|\})""",
    re.VERBOSE,
)
EDGE_LABEL = re.compile(r'(?:--|==|-\.)\s*"[^"]*"\s*(?=[-=.]*>)|\|[^|]*\|')
ARROW = re.compile(r"(?:(?<!\w)[<xo])?[-=.~]{2,}(?:>|[xo](?!\w))?")
NOT_NODES = {"flowchart", "graph", "LR", "RL", "TB", "TD", "BT", "end", "subgraph", "direction"}
SKIPPED_LINES = ("%%", "style ", "classDef ", "class ", "linkStyle ", "click ")


def unlabelled_nodes(block):
    """Node ids that have no label, or a label with no C4 element type."""
    labels, used = {}, set()
    for raw in block:
        line = raw.strip()
        if not line or line.startswith(SKIPPED_LINES):
            continue
        if line.startswith("subgraph"):
            m = re.match(r"subgraph\s+([A-Za-z_]\w*)", line)
            if m:
                labels[m.group(1)] = "[Container:"  # a boundary, not a node to label
            continue
        for m in NODE.finditer(line):
            labels[m["id"]] = m["quoted"] if m["quoted"] is not None else m["bare"]
        rest = NODE.sub(lambda m: f" {m['id']} ", line)
        rest = ARROW.sub(" ", EDGE_LABEL.sub(" ", rest))
        used |= {t for t in re.findall(r"[A-Za-z_]\w*", rest) if t not in NOT_NODES}
    bad = [i for i in sorted(used | set(labels)) if not any(k in labels.get(i, "") for k in C4_MARKERS)]
    return bad


def flowcharts(title):
    return [
        b
        for b in section_blocks(title, "mermaid")
        if next((l.strip() for l in b if l.strip() and not l.strip().startswith("%%")), "").split()[:1]
        in (["flowchart"], ["graph"])
    ]


@pytest.mark.parametrize("title", ["3. Context and scope", "5. Building block view", "7. Deployment view"])
def test_flowchart_nodes_carry_a_c4_element_type(title):
    charts = flowcharts(title)
    assert charts, f"section {title!r} must hold a Mermaid flowchart"
    bad = [(n, i) for n, chart in enumerate(charts, 1) for i in unlabelled_nodes(chart)]
    assert not bad, (
        f"nodes with no C4 element type ({', '.join(C4_MARKERS)}) in {title!r}: "
        + ", ".join(f"diagram {n} node {i}" for n, i in bad)
    )
