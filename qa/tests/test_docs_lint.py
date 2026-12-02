"""The public docs and skills keep their links, privacy and house style (AGENT-414 F-009).

agent-locksmith is a public repository, and its docs and skills are what an
outside operator or agent developer reads first. Three plain checks keep them
honest:

- **Links.** Every relative Markdown link in docs/ (the archive excluded),
  skills/, README.md and CHANGELOG.md's current release section names a file
  that exists, and every `#anchor` names a heading in it (the slug rule of
  test_doc_citations.py). A broken link gets no exception.
- **Private context.** The same files plus examples/ and seed/ hold no bare
  private IPv4 address (10/8, 172.16/12, 192.168/16, 100.64/10; a range in
  CIDR notation is allowed), no hostname under .internal, .lan, .home.arpa or
  .corp, and no email address outside example.com, example.org and
  example.net. When LOCKSMITH_PRIVATE_TERMS_FILE names a file, each line of it
  is one more regex to refuse. The repo holds no list of private names.
- **Style**, on the pages listed in STYLED only: a numbered step or a
  `Step N/M` line is 20 words or fewer, a prose sentence is 25 words or fewer,
  and a word in the glossary's Avoid column, outside backticks, is reported
  with the term to use instead (docs/reference/glossary.md).

Each rule also runs against a fixture under qa/tests/fixtures/docs_lint/ that
breaks only that rule, so a rule that stops biting fails here.

Run `python qa/tests/test_docs_lint.py` for the full report without pytest.
"""

import ipaddress
import os
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "docs_lint"

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_doc_citations import anchors as heading_anchors

# Pages under the style rules (spec C9). A page opts in by being listed here;
# a listed page that doesn't exist yet is skipped until it lands.
STYLED = [
    "docs/services",
    "docs/guide/00-quickstart.md",
    "docs/agents/quickstart.md",
    "docs/development/dependency-licenses.md",
    "docs/reference/glossary.md",
    "skills/locksmith-github",
    "skills/locksmith-slack",
    "skills/locksmith-linear",
    "docs/blog/credentials-agents-can-read.md",
    "docs/architecture.md",
    "docs/adr/kind-taxonomy.md",
    "docs/adr/oauth-credentials.md",
    "docs/adr/credential-custody-backends.md",
]
GLOSSARY = "docs/reference/glossary.md"
MAX_STEP_WORDS = 20
MAX_SENTENCE_WORDS = 25

# Private-context hits that are not private, each as narrow as the hit: the
# file (repo-relative) and a regex the matched text must fit. Every entry is
# explained in the feature's evidence/F-009/exceptions.md. Broken links never
# get one.
PRIVATE_EXCEPTIONS = [
    # The Incus journey's bridge network: an example container address.
    ("docs/guide/09-incus-edge.md", r"10\.0\.0\.10"),
    # A Tailscale address is always in 100.64/10; this one is illustrative.
    ("docs/operator/runbooks/remote-management.md", r"100\.64\.1\.5"),
    # The seeded Ollama route's placeholder upstream, overridden per deployment.
    ("seed/catalog.yaml", r"ollama\.lan"),
    # Docker's own name for the Docker host, the same on every machine.
    ("seed/catalog.yaml", r"host\.docker\.internal"),
]

FENCE = re.compile(r"^\s*(```+|~~~+)")
INLINE_CODE = re.compile(r"(`+)(.+?)\1")
# [text](target) and ![alt](target); the target may sit in <...> and carry a title.
LINK = re.compile(
    r"!?\[(?:[^\[\]]|\[[^\]]*\])*\]\(\s*(<[^>]*>|[^)\s]+)(?:\s+\"[^\"]*\")?\s*\)"
)
REF_DEF = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*(<[^>]*>|\S+)")
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
IPV4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.]*\d)(/\d{1,2})?")
PRIVATE_NETS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
]
HOSTNAME = re.compile(
    r"\b[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9-]+)*\.(?:internal|lan|home\.arpa|corp)\b(?![.-]\w)"
)
EMAIL = re.compile(
    r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b"
)
EMAIL_OK = {"example.com", "example.org", "example.net"}


HTML_ID = re.compile(r"<a\s+(?:id|name)=\"([^\"]+)\"")


def anchors(path):
    """Heading anchors (GitHub's slug rule) plus explicit `<a id>` / `<a name>` targets."""
    return heading_anchors(path) | set(HTML_ID.findall(path.read_text()))


def rel(path, root):
    return path.relative_to(root).as_posix()


def markdown_files(root):
    """docs/ (no archive), skills/, README.md and CHANGELOG.md, as repo paths."""
    out = []
    for top in ("docs", "skills"):
        base = root / top
        if base.is_dir():
            out += sorted(
                p
                for p in base.rglob("*.md")
                if not rel(p, root).startswith("docs/archive/")
            )
    out += [root / n for n in ("README.md", "CHANGELOG.md") if (root / n).is_file()]
    return out


def private_files(root):
    """The link files plus every text file under examples/ and seed/."""
    out = markdown_files(root)
    for top in ("examples", "seed"):
        base = root / top
        if base.is_dir():
            out += sorted(
                p
                for p in base.rglob("*")
                if p.is_file() and "__pycache__" not in p.parts and is_text(p)
            )
    return out


def is_text(path):
    try:
        path.read_text()
    except UnicodeDecodeError:
        return False
    return True


def text_of(path, root):
    """A file's text; CHANGELOG.md only up to the end of its newest release."""
    text = path.read_text()
    if rel(path, root) == "CHANGELOG.md":
        lines = text.splitlines(keepends=True)
        starts = [i for i, l in enumerate(lines) if l.startswith("## ")]
        if starts:
            end = starts[1] if len(starts) > 1 else len(lines)
            # Keep the line numbers: blank out what lies outside the section.
            text = "".join(
                l if starts[0] <= i < end else "\n" for i, l in enumerate(lines)
            )
    return text


def prose_lines(text):
    """(line number, line) for each line outside fenced code."""
    fence = None
    for n, line in enumerate(text.splitlines(), 1):
        m = FENCE.match(line)
        if m:
            if fence is None:
                fence = m.group(1)[:3]
            elif line.strip().startswith(fence):
                fence = None
            continue
        if fence is None:
            yield n, line


def strip_code(line):
    return INLINE_CODE.sub(" ", line)


# ---------------------------------------------------------------- links


def link_hits(root, files=None):
    """`file:line: target ...` for each relative link that doesn't resolve."""
    cache, hits = {}, []
    for path in files if files is not None else markdown_files(root):
        for n, line in prose_lines(text_of(path, root)):
            scan = INLINE_CODE.sub(lambda m: " " * len(m.group(0)), line)
            targets = [m.group(1) for m in LINK.finditer(scan)]
            d = REF_DEF.match(scan)
            if d:
                targets.append(d.group(1))
            for target in targets:
                problem = check_link(path, target.strip("<>"), cache)
                if problem:
                    hits.append(f"{rel(path, root)}:{n}: {target} {problem}")
    return hits


def check_link(path, target, cache):
    if not target or SCHEME.match(target) or target.startswith("/"):
        return None
    file_part, _, anchor = target.partition("#")
    doc = path if not file_part else (path.parent / file_part).resolve()
    if not doc.exists():
        return "names no file"
    if not anchor or doc.is_dir() or doc.suffix != ".md":
        return None
    if doc not in cache:
        cache[doc] = anchors(doc)
    return None if anchor in cache[doc] else "names no heading"


# ---------------------------------------------------------------- private context


def term_patterns():
    name = os.environ.get("LOCKSMITH_PRIVATE_TERMS_FILE")
    if not name:
        return []
    lines = Path(name).read_text().splitlines()
    return [
        re.compile(l, re.IGNORECASE)
        for l in lines
        if l.strip() and not l.startswith("#")
    ]


def private_hits(root, files=None, exceptions=PRIVATE_EXCEPTIONS, terms=None):
    terms = term_patterns() if terms is None else terms
    hits = []
    for path in files if files is not None else private_files(root):
        name = rel(path, root)
        for n, line in enumerate(text_of(path, root).splitlines(), 1):
            for kind, found in private_in(line, terms):
                if any(f == name and re.fullmatch(p, found) for f, p in exceptions):
                    continue
                hits.append(f"{name}:{n}: {kind} {found!r}")
    return hits


def private_in(line, terms):
    for m in IPV4.finditer(line):
        if m.group(2):
            continue  # a range in CIDR notation, not a host
        try:
            ip = ipaddress.ip_address(m.group(1))
        except ValueError:
            continue
        if any(ip in net for net in PRIVATE_NETS):
            yield "private address", m.group(1)
    for m in HOSTNAME.finditer(line):
        yield "private hostname", m.group(0)
    for m in EMAIL.finditer(line):
        if m.group(1).lower() not in EMAIL_OK:
            yield "email", m.group(0)
    for t in terms:
        for m in t.finditer(line):
            yield "private term", m.group(0)


# ---------------------------------------------------------------- style

STEP = re.compile(r"^\s*\d+[.)]\s+(.*)$")
STEP_LINE = re.compile(r"\bStep \d+/\d+\b")
WORD = re.compile(r"[A-Za-z0-9][\w'’/.-]*")
SENTENCE_END = re.compile(r"(?<=[.!?])[\"')\]]*\s+(?=[A-Z0-9\[`*_(\"])")
LINK_TEXT = re.compile(r"!?\[((?:[^\[\]]|\[[^\]]*\])*)\]\([^)]*\)")


def words(text):
    return WORD.findall(LINK_TEXT.sub(r"\1", strip_code(text)))


def styled_files(root):
    out = []
    for entry in STYLED:
        p = root / entry
        if p.is_dir():
            out += sorted(p.rglob("*.md"))
        elif p.is_file():
            out.append(p)
    return out


def glossary(root):
    """{avoided word (lowercase): preferred term} from the glossary table."""
    path = root / GLOSSARY
    if not path.is_file():
        return {}
    avoid = {}
    for line in path.read_text().splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if (
            len(cells) < 3
            or not line.lstrip().startswith("|")
            or set(cells[0]) <= set("-: ")
        ):
            continue
        term = cells[0].strip("*` ")
        if term.lower() == "term":
            continue
        for w in re.split(r"[;,]", cells[2]):
            w = w.strip().strip("\"'“”`").strip()
            if w and w not in ("—", "-", "none"):
                avoid[w.lower()] = term
    return avoid


def units(text):
    """(line number, kind, text) for each prose unit outside fences: a heading,
    a table row, a numbered step, or a paragraph or bullet (its continuation
    lines joined). HTML lines (UAT markers, anchors) and link definitions are skipped."""
    out, cur = [], None
    for n, line in prose_lines(text):
        s = line.strip()
        if not s or s.startswith("<") or REF_DEF.match(line):
            cur = None
            continue
        if s.startswith("#"):
            out.append((n, "heading", s.lstrip("#").strip()))
            cur = None
        elif s.startswith("|"):
            out.append((n, "table", s))
            cur = None
        elif STEP.match(line):
            cur = [n, "step", STEP.match(line).group(1)]
            out.append(cur)
        elif re.match(r"^\s*(?:[-*+]\s+|>)", line) or cur is None:
            cur = [n, "para", re.sub(r"^\s*(?:[-*+]\s+|>+\s*)", "", line).strip()]
            out.append(cur)
        else:
            cur[2] += " " + s
    return [tuple(u) for u in out]


def style_hits(root, files=None):
    avoid = glossary(root)
    hits = []
    for path in files if files is not None else styled_files(root):
        name = rel(path, root)
        text = path.read_text()
        if text.startswith("---\n"):
            end = text.find("\n---\n", 3)
            if end > 0:
                # Blank the frontmatter but keep the line numbers.
                text = "\n" * text[: end + 4].count("\n") + text[end + 5 :]
        for n, kind, body in units(text):
            if kind == "step" or STEP_LINE.search(body):
                count = len(words(body))
                if count > MAX_STEP_WORDS:
                    hits.append(
                        f"{name}:{n}: step of {count} words (max {MAX_STEP_WORDS})"
                    )
            elif kind == "para":
                for sentence in SENTENCE_END.split(body):
                    count = len(words(sentence))
                    if count > MAX_SENTENCE_WORDS:
                        hits.append(
                            f"{name}:{n}: sentence of {count} words (max {MAX_SENTENCE_WORDS}): "
                            f"{sentence[:60]!r}"
                        )
            if name != GLOSSARY:
                hits += avoided(name, n, body, avoid)
    return hits


def avoided(name, n, text, avoid):
    out = []
    plain = strip_code(text).lower()
    for w, term in avoid.items():
        if re.search(rf"(?<![\w-]){re.escape(w)}s?(?![\w-])", plain):
            out.append(f"{name}:{n}: {w!r}: use {term!r}")
    return out


# ---------------------------------------------------------------- tests


def test_public_links_resolve():
    hits = link_hits(ROOT)
    assert not hits, "broken relative links:\n" + "\n".join(hits)


def test_public_files_hold_no_private_context():
    hits = private_hits(ROOT)
    assert not hits, (
        "private context (fix it, or see PRIVATE_EXCEPTIONS):\n" + "\n".join(hits)
    )


def test_styled_pages_follow_the_house_style():
    hits = style_hits(ROOT)
    assert not hits, "style:\n" + "\n".join(hits)


def all_hits(root, terms=()):
    return (
        link_hits(root)
        + private_hits(root, exceptions=[], terms=list(terms))
        + style_hits(root)
    )


def test_clean_fixture_passes_every_rule():
    assert all_hits(FIXTURES / "clean") == []


TERM = re.compile(r"frobnicator", re.IGNORECASE)


@pytest.mark.parametrize(
    "fault, expected",
    [
        ("broken-file", "missing.md names no file"),
        ("broken-anchor", "#nowhere names no heading"),
        ("private-address", "private address '192.168.1.20'"),
        ("private-hostname", "private hostname 'build.example.internal'"),
        ("private-email", "email 'someone@mail.invalid'"),
        ("private-term", "private term 'frobnicator'"),
        ("long-step", "step of 22 words"),
        ("long-step-line", "step of 21 words"),
        ("long-sentence", "sentence of 26 words"),
        ("avoided-word", "'connection': use 'route'"),
    ],
)
def test_each_rule_catches_its_fixture(fault, expected):
    hits = all_hits(FIXTURES / fault, terms=[TERM])
    assert len(hits) == 1 and expected in hits[0], hits


def test_terms_file_adds_patterns(tmp_path, monkeypatch):
    terms = tmp_path / "terms"
    terms.write_text("# a comment\n\nfrobni[c]ator\n")
    monkeypatch.setenv("LOCKSMITH_PRIVATE_TERMS_FILE", str(terms))
    hits = private_hits(FIXTURES / "private-term", exceptions=[])
    assert len(hits) == 1 and "private term" in hits[0], hits
    monkeypatch.delenv("LOCKSMITH_PRIVATE_TERMS_FILE")
    assert private_hits(FIXTURES / "private-term", exceptions=[]) == []


def test_an_exception_is_as_narrow_as_file_and_pattern():
    root = FIXTURES / "private-address"
    assert (
        private_hits(root, exceptions=[("docs/page.md", r"192\.168\.1\.20")], terms=[])
        == []
    )
    assert private_hits(
        root, exceptions=[("docs/other.md", r"192\.168\.1\.20")], terms=[]
    )
    assert private_hits(
        root, exceptions=[("docs/page.md", r"192\.168\.1\.2")], terms=[]
    )


def test_changelog_is_checked_only_in_its_newest_release(tmp_path):
    (tmp_path / "CHANGELOG.md").write_text(
        "# Changelog\n\n## 3.0.0\n\nSee [new](gone.md).\n\n## 2.0.0\n\nSee [old](gone-too.md).\n"
    )
    hits = link_hits(tmp_path)
    lines = (tmp_path / "CHANGELOG.md").read_text().splitlines()
    newest = lines.index("See [new](gone.md).") + 1
    assert len(hits) == 1 and hits[0].startswith(f"CHANGELOG.md:{newest}: gone.md"), hits


def test_glossary_covers_the_required_concepts():
    terms = {
        line.split("|")[1].strip()
        for line in (ROOT / GLOSSARY).read_text().splitlines()
        if line.startswith("| ")
    }
    required = {
        "route",
        "broker route",
        "agent",
        "operator",
        "grant",
        "account binding",
        "request policy",
        "method policy",
        "sealed credential",
        "service skill",
    }
    assert required <= terms, required - terms
    assert "connection" in glossary(ROOT) and glossary(ROOT)["connection"] == "route"


if __name__ == "__main__":
    for title, hits in (
        ("links", link_hits(ROOT)),
        ("private", private_hits(ROOT)),
        ("style", style_hits(ROOT)),
    ):
        print(f"== {title}: {len(hits)}")
        print("\n".join(hits))
