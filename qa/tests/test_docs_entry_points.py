"""The docs entry page keeps its two doors, and the 2.x leftovers stay gone (AGENT-414 D-007).

docs/README.md is the first page an outside reader opens. It has one door
for operators (the quickstart, then every guide journey in order, then the
services pages) and one for agent developers (the agent quickstart, then the
skills). The glossary is linked from Reference. The contributor smoke page
lives in docs/development/, so it doesn't compete with the quickstart, and
the operator runbooks no longer mention the retired `develop` branch.

Links themselves are checked by test_docs_lint.py; this test checks order
and presence.
"""

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
README = ROOT / "docs" / "README.md"


def section(text: str, heading: str) -> str:
    """Body of the `## heading` section, up to the next `## ` heading."""
    m = re.search(
        rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)", text, re.MULTILINE | re.DOTALL
    )
    assert m, f"docs/README.md has no '## {heading}' section"
    return m.group(1)


def links(text: str) -> list[str]:
    return re.findall(r"\]\(([^)#\s]+)", text)


def test_operators_door_lists_quickstart_journeys_then_services():
    ops = links(section(README.read_text(), "Operators"))
    journeys = sorted(p.name for p in (ROOT / "docs" / "guide").glob("[0-9][0-9]-*.md"))
    assert journeys[0] == "00-quickstart.md"
    body = section(README.read_text(), "Operators")
    numbered = re.findall(r"^\d+\. \[[^]]*\]\(([^)]+)\)", body, re.MULTILINE)
    assert numbered == [f"guide/{j}" for j in journeys], (
        "journeys missing or out of order"
    )
    guide = numbered
    assert ops[0] == "guide/00-quickstart.md"
    assert ops.index("services/README.md") > ops.index(guide[-1])


def test_agent_developers_door_starts_with_quickstart_and_skills():
    agt = links(section(README.read_text(), "Agent developers"))
    assert agt[0] == "agents/quickstart.md"
    skills = sorted(p.parent.name for p in (ROOT / "skills").glob("*/SKILL.md"))
    listed = [link for link in agt if link.startswith("../skills/")]
    assert sorted(Path(link).parent.name for link in listed) == skills
    assert agt.index(listed[-1]) < agt.index("agents/README.md")


def test_reference_links_glossary():
    assert "reference/glossary.md" in links(section(README.read_text(), "Reference"))


def test_no_empty_section():
    text = README.read_text()
    bodies = re.split(r"^#{2,3} .*\n", text, flags=re.MULTILINE)[1:]
    assert all(b.strip() for b in bodies), "an empty section in docs/README.md"


def test_getting_started_lives_in_development_only():
    assert not (ROOT / "docs" / "getting-started.md").exists()
    assert (ROOT / "docs" / "development" / "getting-started.md").exists()
    hits = subprocess.run(
        ["git", "grep", "-nE", r"[^ ]getting-started\.md", "--", ".", ":!docs/archive"],
        check=False,
        cwd=ROOT,
        capture_output=True,
        text=True,
    ).stdout
    # Every reference must resolve to docs/development/getting-started.md:
    # a `development/` path, or a bare name from inside docs/development/.
    stale = []
    for line in hits.splitlines():
        path = line.split(":", 1)[0]
        if path == "qa/tests/test_docs_entry_points.py":
            continue
        for target in re.findall(r"[(\"]([^()\"\s]*getting-started\.md)", line):
            ok = target.endswith("development/getting-started.md") or (
                target == "getting-started.md" and path.startswith("docs/development/")
            )
            if not ok:
                stale.append(line)
    assert stale == [], "references to the old getting-started path:\n" + "\n".join(
        stale
    )


def test_runbooks_do_not_mention_develop():
    hits = subprocess.run(
        ["git", "grep", "-n", "develop", "--", "docs/operator/runbooks"],
        check=False,
        cwd=ROOT,
        capture_output=True,
        text=True,
    ).stdout
    assert hits == "", hits


def test_operator_index_drops_the_2x_runbook_notes():
    text = (ROOT / "docs" / "operator" / "README.md").read_text()
    assert not re.search(r"develop\b|earlier milestones", text)
