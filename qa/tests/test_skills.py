"""Every skill under skills/ follows the Agent Skills format (AGENT-414 F-001, C6).

The daemon embeds skills/*/SKILL.md and serves them (GET /skill), so a skill
that breaks the published format breaks every agent that installs it. This is
a plain check of the format's rules, with no dependency on `skills-ref`:

- frontmatter keys come only from name, description, license, compatibility,
  metadata and allowed-tools;
- name equals the skill's directory, is lowercase letters, digits and single
  hyphens, and is at most 64 characters;
- description is 1-1024 characters and names Locksmith;
- the body after the frontmatter is at most 500 lines;
- metadata.version equals Cargo.toml's package version;
- every relative link into references/ or assets/ resolves.

Each rule is also run against a fixture skill that breaks only that rule
(qa/tests/fixtures/skills/<fault>/), so a rule that stops biting fails here.
"""

import re
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
SKILLS = ROOT / "skills"
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "skills"

ALLOWED_KEYS = {
    "name",
    "description",
    "license",
    "compatibility",
    "metadata",
    "allowed-tools",
}
NAME = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
MAX_NAME = 64
MAX_DESCRIPTION = 1024
MAX_BODY_LINES = 500
# A Markdown link or image target that starts with references/ or assets/
# (optionally ./), up to an optional #fragment.
LOCAL_LINK = re.compile(r"\]\(\s*(?:\./)?((?:references|assets)/[^)\s#]+)")
FENCE = re.compile(r"^(```+|~~~+)")


def cargo_version():
    with open(ROOT / "Cargo.toml", "rb") as f:
        return tomllib.load(f)["package"]["version"]


def split(text):
    """(frontmatter mapping, body); ValueError or TypeError when there is none."""
    if not text.startswith("---\n"):
        raise ValueError("no frontmatter: SKILL.md must start with '---'")
    end = text.find("\n---\n", 3)
    if end < 0:
        raise ValueError("frontmatter is not closed by a '---' line")
    meta = yaml.safe_load(text[4 : end + 1])
    if not isinstance(meta, dict):
        raise TypeError("frontmatter is not a YAML mapping")
    return meta, text[end + len("\n---\n") :]


def links_outside_code(body):
    """Relative references/ and assets/ link targets, skipping fenced code."""
    fenced = False
    for line in body.splitlines():
        if FENCE.match(line.lstrip()):
            fenced = not fenced
            continue
        if not fenced:
            yield from LOCAL_LINK.findall(line)


def problems(skill_md, version):
    """Every Agent Skills rule SKILL.md breaks, as (rule, message) pairs."""
    directory = skill_md.parent
    try:
        meta, body = split(skill_md.read_text(encoding="utf-8"))
    except (ValueError, TypeError, yaml.YAMLError) as e:
        return [("frontmatter", str(e))]
    found = []

    extra = sorted(set(meta) - ALLOWED_KEYS)
    if extra:
        found.append(("keys", f"frontmatter keys outside the format: {extra}"))

    name = meta.get("name")
    if not isinstance(name, str) or name != directory.name:
        found.append(
            ("name-dir", f"name {name!r} is not the directory {directory.name!r}")
        )
    if not isinstance(name, str) or not NAME.match(name):
        found.append(
            (
                "name-pattern",
                f"name {name!r} is not lowercase letters, digits and single hyphens",
            )
        )
    if isinstance(name, str) and len(name) > MAX_NAME:
        found.append(
            ("name-length", f"name is {len(name)} characters, over {MAX_NAME}")
        )

    description = meta.get("description")
    if not isinstance(description, str) or not description.strip():
        found.append(("description-empty", "description is missing or empty"))
    else:
        if len(description) > MAX_DESCRIPTION:
            found.append(
                (
                    "description-length",
                    f"description is {len(description)} characters, over {MAX_DESCRIPTION}",
                )
            )
        if "Locksmith" not in description:
            found.append(
                ("description-locksmith", "description does not name Locksmith")
            )

    lines = len(body.splitlines())
    if lines > MAX_BODY_LINES:
        found.append(("body-length", f"body is {lines} lines, over {MAX_BODY_LINES}"))

    metadata = meta.get("metadata")
    got = metadata.get("version") if isinstance(metadata, dict) else None
    if str(got) != version or not isinstance(got, str):
        found.append(
            (
                "version",
                f"metadata.version {got!r} is not Cargo.toml's version {version!r}",
            )
        )

    for target in links_outside_code(body):
        if not (directory / target).exists():
            found.append(("link", f"link to {target} does not exist"))
    return found


def skill_files(root):
    return sorted(root.glob("*/SKILL.md"))


SHIPPED = skill_files(SKILLS)


def test_skills_directory_holds_skills():
    assert SHIPPED, "skills/ holds no */SKILL.md"
    # A directory without SKILL.md would be skipped silently, not checked.
    bare = [
        d.name
        for d in SKILLS.iterdir()
        if d.is_dir() and not (d / "SKILL.md").is_file()
    ]
    assert not bare, f"skills/ directories without a SKILL.md: {bare}"


@pytest.mark.parametrize("skill_md", SHIPPED, ids=lambda p: p.parent.name)
def test_shipped_skill_follows_the_format(skill_md):
    found = problems(skill_md, cargo_version())
    assert not found, "\n".join(
        f"{skill_md.relative_to(ROOT)}: {msg}" for _, msg in found
    )


# Fixture skills, one per fault. Each must break its rule and no other, so a
# fixture can't pass by tripping a neighbouring rule. They pin the version
# below rather than Cargo's, so a release bump doesn't touch them.
FIXTURE_VERSION = "9.9.9"
FAULTS = {
    "unknown-key": "keys",
    "name-not-directory": "name-dir",
    "name-pattern": "name-pattern",
    "name-too-long": "name-length",
    "description-empty": "description-empty",
    "description-too-long": "description-length",
    "description-no-locksmith": "description-locksmith",
    "body-too-long": "body-length",
    "version-mismatch": "version",
    "missing-reference": "link",
    "missing-asset": "link",
}


def fixture_skill(fault):
    found = skill_files(FIXTURES / fault)
    assert len(found) == 1, (
        f"fixture {fault} must hold exactly one */SKILL.md, found {found}"
    )
    return found[0]


def test_valid_fixture_passes():
    assert problems(fixture_skill("valid"), FIXTURE_VERSION) == []


@pytest.mark.parametrize("fault,rule", sorted(FAULTS.items()))
def test_each_rule_bites(fault, rule):
    rules = [r for r, _ in problems(fixture_skill(fault), FIXTURE_VERSION)]
    assert rules == [rule], f"fixture {fault}: expected only {rule!r}, got {rules}"


def test_every_fault_has_a_fixture():
    on_disk = {d.name for d in FIXTURES.iterdir() if d.is_dir()} - {"valid"}
    assert on_disk == set(FAULTS), (
        f"fixtures and FAULTS disagree: {on_disk ^ set(FAULTS)}"
    )
