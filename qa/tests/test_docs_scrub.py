"""Docs scrub residuals stay fixed (AGENT-418 items 1-2, AGENT-414 D-010).

Every markdown page under docs/ ends with a newline (ADR-0003 once didn't),
and the archived runbooks name a generic agent launcher, not a site
repository's script.
"""

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def tracked(pattern: str) -> list[Path]:
    # git's default pathspec lets `*` match `/`, so "docs/*.md" is recursive.
    out = subprocess.run(
        ["git", "ls-files", pattern],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return [ROOT / line for line in out.splitlines()]


def test_docs_pages_end_with_newline():
    pages = tracked("docs/*.md")
    assert pages, "no tracked docs/*.md files"
    missing = [
        str(p.relative_to(ROOT))
        for p in pages
        if p.stat().st_size and not p.read_bytes().endswith(b"\n")
    ]
    assert missing == [], f"no trailing newline: {missing}"


def test_archived_runbook_launcher_is_generic():
    runbook = ROOT / "docs/archive/v2/runbooks/m9-proxy-bearer-acl.md"
    text = runbook.read_text()
    assert "# launch-agent.sh — example" in text
    archive = "\n".join(p.read_text() for p in tracked("docs/archive/*.md"))
    assert "hermes-site" not in archive
