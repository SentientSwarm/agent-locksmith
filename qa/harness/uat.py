"""Close a UAT run: check the executable pages against what ran, render them, publish figures.

The executable pages are every `docs/guide/*.md` plus the pages in `EXTRA`
(service setup pages, the agent quickstart and the service skills). A run
fails when a marked step on any of them was never executed, or when a guide
page references a figure the run did not produce. Figures are optional
outside `docs/guide`. The bundle gets `guide/`: every page under its
repo-relative path, guide images pointing at this run's `shots/`, so the proof
reads as the pages as executed, plus `NOT-EXECUTED.md`.
"""

from __future__ import annotations

import os
import shutil
import socket
from pathlib import Path

from .guide import load
from .journey import Journey

REPO = Path(__file__).resolve().parents[2]
GUIDE = REPO / "docs" / "guide"
# Executable pages outside docs/guide (spec C11). A listed page that does not
# exist yet is skipped; once it lands, its marked steps must run.
EXTRA = (
    "docs/services/github.md",
    "docs/services/slack.md",
    "docs/services/linear.md",
    "docs/agents/quickstart.md",
    "skills/locksmith-github/SKILL.md",
    "skills/locksmith-slack/SKILL.md",
    "skills/locksmith-linear/SKILL.md",
)


def pages(root: Path = REPO) -> list[Path]:
    """The executable pages under `root`: docs/guide/*.md, then EXTRA that exist."""
    guide = sorted((root / "docs" / "guide").glob("*.md"))
    return guide + [root / rel for rel in EXTRA if (root / rel).is_file()]


def port_open(port: str | int) -> bool:
    with socket.create_connection(("127.0.0.1", int(port)), timeout=1):
        return True


def daemon_ready(j: Journey, *ports: str) -> bool:
    """The daemon accepts admin commands: its ports listen and its admin socket accepts.

    The daemon binds the agent port before it opens the database and binds the
    admin socket, so an open port alone does not mean admin commands will work.
    It also leaves the socket file behind on exit, so connect rather than stat.
    """
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(1)
        s.connect(j.var("LOCKSMITH_SOCKET"))
    return all(port_open(j.var(p)) for p in ports)


def finish(
    journeys: list[Journey], out: Path, keyword: str | None, root: Path = REPO
) -> list[str]:
    errors: list[str] = []
    ran: dict[Path, set[str]] = {}
    for j in journeys:
        ran.setdefault(j.page.path.resolve(), set()).update(j.ran)
    guide = (root / "docs" / "guide").resolve()
    documentation_only: dict[str, list[int]] = {}
    (out / "guide").mkdir(exist_ok=True)
    for path in pages(root):
        page = load(path)
        rel = path.relative_to(root).as_posix()
        in_guide = path.resolve().parent == guide
        documentation_only[rel] = page.unmarked
        if not keyword:
            missing_steps = sorted(set(page.steps) - ran.get(path.resolve(), set()))
            errors += [f"{rel}: step {s} never ran" for s in missing_steps]
            if in_guide:
                for fig in page.figures:
                    if not (out / "shots" / fig.removeprefix("img/")).exists():
                        errors.append(f"{rel}: figure {fig} not produced by this run")
        dest = out / "guide" / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        text = path.read_text()
        if in_guide:
            shots = Path(os.path.relpath(out / "shots", dest.parent)).as_posix()
            text = text.replace("](img/", f"]({shots}/")
        dest.write_text(text)
    subs = {
        f"{_rel(j.page.path, root)}: {note}"
        for j in journeys
        for note in j.substitutions
    }
    _write_manifest_note(out, documentation_only, sorted(subs))
    return errors


def _rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.name


def _write_manifest_note(
    out: Path, documentation_only: dict[str, list[int]], subs: list[str]
) -> None:
    lines = ["# Shell blocks not executed by this run", ""]
    lines += [
        "Unmarked blocks are documentation only (for example a build or install command the run replaces with --bins).",
        "",
    ]
    for name, at in documentation_only.items():
        lines.append(
            f"- {name}: {', '.join(f'line {n}' for n in at) if at else 'none'}"
        )
    lines += ["", "## Substitutions", "", "What this run stood in for:", ""]
    lines += [f"- {s}" for s in subs] or ["- none"]
    (out / "guide" / "NOT-EXECUTED.md").write_text("\n".join(lines) + "\n")


def publish(out: Path, guide: Path = GUIDE) -> None:
    """Replace `guide`/img with exactly the figures the guide references.

    Only docs/guide pages publish figures; other executable pages have none
    to publish. Call only after a complete run passed its gate and the
    redaction scan. Every source figure is checked before anything is removed.
    """
    img = guide / "img"
    referenced = {
        fig.removeprefix("img/") for p in guide.glob("*.md") for fig in load(p).figures
    }
    missing = sorted(r for r in referenced if not (out / "shots" / r).is_file())
    if missing:
        raise FileNotFoundError(f"figures not in {out / 'shots'}: {', '.join(missing)}")
    if img.exists():
        shutil.rmtree(img)
    for rel in sorted(referenced):
        dest = img / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(out / "shots" / rel, dest)
