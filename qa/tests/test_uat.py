"""UAT gate, figure publishing, and the journey's env carry and secret harvest."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from harness import uat
from harness.evidence import Bundle
from harness.guide import load
from harness.journey import Journey
from harness.redact import Canaries

PAGE = """# Page

The demo account is public-demo-value.

<!-- uat:step one -->
```sh
export DEMO_TOKEN=public-demo-value
export API_TOKEN="private-value-$((1000 + 234))"
export CARRIED=yes
cd "$HOME"
mkdir -p sub && cd sub
```

![One](img/page/one.svg)

<!-- uat:step two -->
```sh
echo "$CARRIED $PINNED $(basename "$PWD")"
echo '{"access_token": "field-secret-5678"}'
```

![Two](img/page/two.svg)
"""


SERVICE = """# GitHub

<!-- uat:step token -->
```sh
echo token
```

```sh
echo documentation only
```
"""


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    (root / "docs" / "guide").mkdir(parents=True)
    (root / "docs" / "guide" / "page.md").write_text(PAGE)
    return root


@pytest.fixture
def guide(repo):
    return repo / "docs" / "guide"


def write(repo, rel, text):
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def ran(page, *steps):
    if page.is_dir():  # the guide directory: its page.md
        page = page / "page.md"
    return SimpleNamespace(page=load(page), ran=list(steps), substitutions=[])


def shots(out, *names):
    for name in names:
        path = out / "shots" / "page" / f"{name}.svg"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"<svg>{name}</svg>")


def test_finish_reports_unrun_steps_and_missing_figures(tmp_path, repo, guide):
    out = tmp_path / "out"
    shots(out, "one")
    errors = uat.finish([ran(guide, "one")], out, None, repo)
    assert errors == [
        "docs/guide/page.md: step two never ran",
        "docs/guide/page.md: figure img/page/two.svg not produced by this run",
    ]
    assert (out / "guide" / "NOT-EXECUTED.md").exists()
    rendered = out / "guide" / "docs" / "guide" / "page.md"
    assert "](../../../shots/page/one.svg)" in rendered.read_text()
    assert (rendered.parent / "../../../shots/page/one.svg").resolve().is_file()


def test_filtered_run_skips_completeness(tmp_path, repo, guide):
    out = tmp_path / "out"
    out.mkdir()
    assert uat.finish([ran(guide)], out, "test_x", repo) == []


def test_unrun_step_on_a_listed_services_page_fails_the_close(tmp_path, repo, guide):
    out = tmp_path / "out"
    shots(out, "one", "two")
    page = write(repo, "docs/services/github.md", SERVICE)
    errors = uat.finish([ran(guide, "one", "two")], out, None, repo)
    assert errors == ["docs/services/github.md: step token never ran"]
    (at,) = load(page).unmarked  # the documentation-only block
    note = (out / "guide" / "NOT-EXECUTED.md").read_text()
    assert f"- docs/services/github.md: line {at}\n" in note
    assert (out / "guide" / "docs" / "services" / "github.md").read_text() == SERVICE


def test_a_listed_page_whose_steps_ran_closes_without_figures(tmp_path, repo, guide):
    out = tmp_path / "out"
    shots(out, "one", "two")
    page = write(repo, "docs/services/github.md", SERVICE)
    assert (
        uat.finish([ran(guide, "one", "two"), ran(page, "token")], out, None, repo)
        == []
    )


def test_unlisted_page_under_docs_is_ignored(tmp_path, repo, guide):
    out = tmp_path / "out"
    shots(out, "one", "two")
    write(repo, "docs/services/README.md", SERVICE)
    write(repo, "docs/operator/other.md", SERVICE)
    assert uat.finish([ran(guide, "one", "two")], out, None, repo) == []
    assert not (out / "guide" / "docs" / "services").exists()
    assert "other.md" not in (out / "guide" / "NOT-EXECUTED.md").read_text()


def test_skills_are_told_apart_by_path_not_name(tmp_path, repo, guide):
    out = tmp_path / "out"
    shots(out, "one", "two")
    github = write(repo, "skills/locksmith-github/SKILL.md", SERVICE)
    write(repo, "skills/locksmith-slack/SKILL.md", SERVICE)
    errors = uat.finish(
        [ran(guide, "one", "two"), ran(github, "token")], out, None, repo
    )
    assert errors == ["skills/locksmith-slack/SKILL.md: step token never ran"]
    assert load(github).slug == "locksmith-github"


def test_figures_outside_the_guide_are_neither_required_nor_rewritten(
    tmp_path, repo, guide
):
    out = tmp_path / "out"
    shots(out, "one", "two")
    text = SERVICE + "\n![Shot](img/github/token.svg)\n"
    page = write(repo, "docs/services/github.md", text)
    assert (
        uat.finish([ran(guide, "one", "two"), ran(page, "token")], out, None, repo)
        == []
    )
    assert (out / "guide" / "docs" / "services" / "github.md").read_text() == text


def test_executable_pages_are_the_guide_then_the_listed_pages(repo):
    write(repo, "docs/agents/quickstart.md", SERVICE)
    write(repo, "docs/agents/other.md", SERVICE)
    rel = [p.relative_to(repo).as_posix() for p in uat.pages(repo)]
    assert rel == ["docs/guide/page.md", "docs/agents/quickstart.md"]
    assert "docs/services/github.md" in uat.EXTRA
    assert "skills/locksmith-linear/SKILL.md" in uat.EXTRA


def test_page_slugs_keep_guide_stems_and_separate_the_rest(tmp_path):
    slugs = {
        rel: load(write(tmp_path, rel, SERVICE)).slug
        for rel in [
            "docs/guide/01-install.md",
            "docs/services/github.md",
            "docs/agents/quickstart.md",
            "skills/locksmith-github/SKILL.md",
        ]
    }
    assert slugs == {
        "docs/guide/01-install.md": "01-install",
        "docs/services/github.md": "services-github",
        "docs/agents/quickstart.md": "agents-quickstart",
        "skills/locksmith-github/SKILL.md": "locksmith-github",
    }


def test_publish_writes_only_guide_figures(tmp_path, repo, guide):
    write(
        repo, "docs/services/github.md", SERVICE + "\n![Shot](img/github/token.svg)\n"
    )
    out = tmp_path / "out"
    shots(out, "one", "two")
    uat.publish(out, guide)
    assert not (repo / "docs" / "services" / "img").exists()
    assert sorted(p.name for p in (guide / "img").rglob("*.svg")) == [
        "one.svg",
        "two.svg",
    ]


def test_publish_leaves_figures_alone_when_any_is_missing(tmp_path, guide):
    (guide / "img").mkdir()
    (guide / "img" / "keep.svg").write_text("old")
    out = tmp_path / "out"
    shots(out, "one")
    with pytest.raises(FileNotFoundError, match="page/two.svg"):
        uat.publish(out, guide)
    assert (guide / "img" / "keep.svg").read_text() == "old"


def test_publish_replaces_figures_with_exactly_the_referenced_ones(tmp_path, guide):
    (guide / "img").mkdir()
    (guide / "img" / "stale.svg").write_text("old")
    out = tmp_path / "out"
    shots(out, "one", "two", "unreferenced")
    uat.publish(out, guide)
    published = sorted(
        p.relative_to(guide / "img").as_posix() for p in (guide / "img").rglob("*.svg")
    )
    assert published == ["page/one.svg", "page/two.svg"]


@pytest.fixture
def journey(tmp_path, guide):
    bins = tmp_path / "bins"
    bins.mkdir()
    canaries = Canaries()
    j = Journey(
        load(guide / "page.md"),
        bins,
        Bundle(tmp_path / "out", canaries),
        canaries,
        {"PINNED": "pin"},
    )
    yield j
    j.close()


def test_steps_carry_env_and_directory_and_pins_win(journey):
    journey.run("one", shot=False)
    out = journey.run("two", shot=False).out
    assert out.splitlines()[0] == "yes pin sub"


def test_pins_override_a_step_that_exports_them(journey):
    journey._bash("export PINNED=changed", 10, carry=True)
    assert journey.var("PINNED") == "pin"


def test_secret_env_and_fields_become_canaries_unless_public(journey):
    journey.run("one", shot=False)
    journey.run("two", shot=False)
    labels = journey.canaries.labels()
    assert "env-api_token" in labels
    assert "field-access_token" in labels
    assert "env-demo_token" not in labels  # printed as a whole token in the guide
    assert journey.canaries.redact("private-value-1234") != "private-value-1234"


def test_public_exemption_needs_a_whole_token(journey):
    assert journey._is_public("public-demo-value")
    assert not journey._is_public("demo-value")  # only part of a token in the guide


def test_secret_file_registers_its_contents(journey, tmp_path):
    home = tmp_path / "lshome"
    home.mkdir()
    (home / "k.key").write_text("c2VhbGluZy1rZXktdmFsdWU=\n")
    journey.env["LOCKSMITH_HOME"] = str(home)
    journey.secret_file("k.key", "sealing")
    assert "sealing" in journey.canaries.labels()


def test_publish_requires_a_complete_uat_run():
    import run

    with pytest.raises(SystemExit):
        run.parse_args(
            [
                "--bins",
                "b",
                "--out",
                "o",
                "--suite",
                "uat",
                "--publish-figures",
                "-k",
                "x",
            ]
        )
    with pytest.raises(SystemExit):
        run.parse_args(["--bins", "b", "--out", "o", "--publish-figures"])
    assert run.parse_args(
        ["--bins", "b", "--out", "o", "--suite", "uat", "--publish-figures"]
    ).publish_figures


def test_daemon_ready_needs_a_listening_admin_socket(tmp_path):
    stale = tmp_path / "admin.sock"
    stale.write_text("")  # a file left behind by an earlier daemon is not a socket
    j = SimpleNamespace(
        var=lambda name: str(stale) if name == "LOCKSMITH_SOCKET" else ""
    )
    with pytest.raises(OSError):
        uat.daemon_ready(j)
    assert Path(stale).exists()
