"""The design post keeps its shape (AGENT-414 D-011).

docs/blog/credentials-agents-can-read.md stays a draft until the owner
publishes it, links the architecture doc, both ADRs it tells the story of and
the service pages, ends with its links section, and keeps a source note for
its figures. Links, private context and house style are test_docs_lint.py's
job (the post is in its STYLED list).
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
POST = ROOT / "docs/blog/credentials-agents-can-read.md"


def front_matter(text):
    m = re.match(r"---\n(.*?)\n---\n", text, re.DOTALL)
    assert m, "post has no front matter"
    return dict(line.split(":", 1) for line in m.group(1).splitlines() if ":" in line)


def test_front_matter_is_a_draft_for_agent_414():
    fm = {k.strip(): v.strip() for k, v in front_matter(POST.read_text()).items()}
    assert fm["status"] == "draft"
    assert fm["linear"] == "AGENT-414"
    assert fm["feature"] == "agent-414-onboarding-and-consumption"
    assert fm["architecture"].endswith("docs/concepts/architecture.md")
    assert fm["title"]


def test_links_the_design_records():
    text = POST.read_text()
    for target in (
        "../concepts/architecture.md",
        "../adr/0006-route-request-policy.md",
        "../adr/0007-agent-guidance-and-service-skills.md",
        "../services/README.md",
        "../services/github.md",
    ):
        assert f"]({target}" in text, f"post doesn't link {target}"


def test_ends_with_links_and_sources():
    text = POST.read_text()
    headings = re.findall(r"^## (.+)$", text, re.MULTILINE)
    assert headings[-1] == "Where to go next"
    assert "<!--\nSources for the figures" in text
