"""Agent discovery surfaces: /skill, /tools, /models
(docs/reference/wire-contract.md "Endpoints")."""

from pathlib import Path

import pytest

from fakes.agt_support import enrol, put_tool
from fakes.agt_upstream import Upstream

case = pytest.mark.case
WIRE = "docs/reference/wire-contract.md"
SKILL_MD = Path(__file__).resolve().parents[2] / "skills" / "locksmith" / "SKILL.md"
BAD_BEARER = "lk_qaAgtNotARealPublicId0.not-a-real-secret-value-for-agt-cases-00"


@pytest.fixture(scope="module")
def disc(target_factory):
    up = Upstream()
    t = target_factory(label="agt-discovery", upstream=False)
    for name in ("agt-d-tool1", "agt-d-tool2"):
        put_tool(t, name, f"{up.url}/{name}")
    for name in ("agt-d-model1", "agt-d-model2"):
        put = t.cli(
            "model",
            "put",
            name,
            "--upstream",
            f"{up.url}/{name}",
            "--auth",
            "none",
            "--metadata",
            "modality=text",
            "--metadata",
            "provider=qa",
        )
        assert put.code == 0, put.err
    agent = enrol(
        t,
        "qa-agt-discovery",
        ["agt-d-tool1", "agt-d-model1"],
        {"agt-d-tool1": ["--no-auth"], "agt-d-model1": ["--no-auth"]},
    )
    yield t, agent
    up.close()


@case("SMK-AGT-001", area="AGT", kind="positive", covers=["agent.GET./skill"])
def test_skill_generic_without_bearer(disc):
    """docs/reference/wire-contract.md#get-skill--agent-skill-rendering — no bearer returns the generic form, same for every
    requester, `Cache-Control: public, max-age=86400`, text/markdown. It opens with
    skills/locksmith/SKILL.md's Agent Skills frontmatter (AGENT-414 F-001)."""
    t, _ = disc
    first, second = t.http("GET", "/skill"), t.http("GET", "/skill")
    assert first.status == 200
    source = SKILL_MD.read_text(encoding="utf-8")
    frontmatter = source[: source.index("\n---\n", 3) + len("\n---\n")]
    assert first.text.startswith(frontmatter), (
        "generic /skill does not open with the skill's frontmatter"
    )
    assert "\nmetadata:\n  version: " in frontmatter and "\nformat:" not in frontmatter
    assert first.headers.get("cache-control") == "public, max-age=86400"
    assert first.headers.get("content-type", "").startswith("text/markdown")
    assert first.text == second.text
    for name in ("agt-d-tool1", "agt-d-tool2", "agt-d-model1"):
        assert name not in first.text, "generic /skill leaked a catalog entry"


@case("SMK-AGT-002", area="AGT", kind="positive", covers=["agent.GET./skill"])
def test_skill_personalised_with_bearer(disc):
    """docs/reference/wire-contract.md#get-skill--agent-skill-rendering — a valid bearer returns the personalised catalog of the
    agent's ACL-eligible tools with `Cache-Control: private, no-cache, no-store`."""
    t, agent = disc
    resp = t.http("GET", "/skill", token=agent["token"])
    assert resp.status == 200
    assert resp.headers.get("cache-control") == "private, no-cache, no-store"
    assert resp.headers.get("content-type", "").startswith("text/markdown")
    assert "agt-d-tool1" in resp.text
    assert "agt-d-tool2" not in resp.text, (
        "personalised /skill lists a tool outside the ACL"
    )


@case(
    "SMK-AGT-003",
    area="AGT",
    kind="refusal",
    covers=["agent.GET./skill"],
    codes=["invalid_credential"],
)
def test_skill_invalid_bearer_is_401(disc):
    """src/app.rs skill route + docs/reference/wire-contract.md#get-skill--agent-skill-rendering + docs/reference/error-envelope.md#the-type--code-matrix — a present but
    invalid bearer is 401 invalid_credential, never a silent downgrade to generic."""
    t, _ = disc
    resp = t.http("GET", "/skill", token=BAD_BEARER)
    assert resp.status == 401
    assert resp.code == "invalid_credential"


SKILLS = Path(__file__).resolve().parents[2] / "skills"
NAMED = "docs/reference/wire-contract.md#get-skillname--one-embedded-skill"


def served_skills() -> list[str]:
    """Every skill under skills/: GET /skill/{name} serves exactly these."""
    return sorted(p.parent.name for p in SKILLS.glob("*/SKILL.md"))


@case("SMK-AGT-008", area="AGT", kind="positive", covers=["agent.GET./skill/{name}"])
def test_named_skill_serves_each_skill(disc):
    """docs/reference/wire-contract.md#get-skillname--one-embedded-skill — every skill
    under skills/ is 200 text/markdown, `public, max-age=86400`, the repo file byte for
    byte (locksmith: the bearer-less /skill text), and the same body with a valid
    bearer, with no catalog entry in it (AGENT-414 F-002)."""
    t, agent = disc
    names = served_skills()
    assert "locksmith" in names
    generic = t.http("GET", "/skill").text
    for name in names:
        want = generic if name == "locksmith" else (SKILLS / name / "SKILL.md").read_text(encoding="utf-8")
        for token in (None, agent["token"]):
            resp = t.http("GET", f"/skill/{name}", token=token)
            assert resp.status == 200, (name, token is not None, resp.status)
            assert resp.headers.get("content-type") == "text/markdown; charset=utf-8"
            assert resp.headers.get("cache-control") == "public, max-age=86400"
            assert resp.text == want, f"/skill/{name} is not skills/{name}/SKILL.md"
            for leak in ("agt-d-tool1", "agt-d-model1", "qa-agt-discovery"):
                assert leak not in resp.text, f"/skill/{name} leaked {leak}"


@case(
    "SMK-AGT-009",
    area="AGT",
    kind="refusal",
    covers=["agent.GET./skill/{name}"],
    codes=["invalid_credential"],
)
def test_named_skill_invalid_bearer_is_401(disc):
    """docs/reference/wire-contract.md#get-skillname--one-embedded-skill — a present but
    invalid bearer is 401 invalid_credential, as on /skill (SMK-AGT-003)."""
    t, _ = disc
    for name in served_skills():
        resp = t.http("GET", f"/skill/{name}", token=BAD_BEARER)
        assert resp.status == 401, name
        assert resp.code == "invalid_credential"


@case(
    "SMK-AGT-024",
    area="AGT",
    kind="refusal",
    covers=["agent.GET./skill/{name}"],
    codes=["not_found"],
)
def test_named_skill_unknown_is_404(disc):
    """docs/reference/wire-contract.md#get-skillname--one-embedded-skill — an unknown,
    empty, upper-case or traversal name is 404 not_found in the error envelope, with or
    without a valid bearer, and the body never repeats the name."""
    t, agent = disc
    probes = {
        "/skill/locksmith-nope-zq7": "locksmith-nope-zq7",
        "/skill/": None,
        "/skill/LOCKSMITH": "LOCKSMITH",
        "/skill/Locksmith": "Locksmith",
        "/skill/..%2Fskill": "..",
        "/skill/locksmith%2Freferences": "references",
        "/skill/locksmith%2Freferences%2Fcodex.md": "codex.md",
    }
    for path, echo in probes.items():
        for token in (None, agent["token"]):
            resp = t.http("GET", path, token=token)
            assert resp.status == 404, (path, resp.status, resp.text[:200])
            assert resp.json is not None, f"{path}: no error envelope"
            assert resp.json["error"]["type"] == "not_found"
            assert resp.code == "not_found"
            if echo:
                assert echo not in resp.text, f"{path} echoed {echo!r}"


@case("SMK-AGT-004", area="AGT", kind="positive", covers=["agent.GET./tools"])
def test_tools_is_acl_filtered_tool_kind_only(disc):
    """docs/reference/wire-contract.md#get-tools--kindtool-discovery — /tools returns ONLY kind=tool entries the agent's allowlist
    permits; active DB entries report activation active and credential_readiness not_checked."""
    t, agent = disc
    resp = t.http("GET", "/tools", token=agent["token"])
    assert resp.status == 200
    tools = {e["name"]: e for e in resp.json["tools"]}
    assert set(tools) == {"agt-d-tool1"}
    entry = tools["agt-d-tool1"]
    assert entry["path"] == "/api/agt-d-tool1"
    assert entry["activation"] == "active"
    assert entry["credential_readiness"] == "not_checked"


@case(
    "SMK-AGT-005",
    area="AGT",
    kind="refusal",
    covers=["agent.GET./tools"],
    codes=["invalid_credential"],
)
def test_tools_without_bearer_is_401(disc):
    """docs/reference/wire-contract.md#authentication — every endpoint except /livez, /readyz, /version, /skill needs a
    bearer; docs/reference/error-envelope.md#the-type--code-matrix missing bearer is 401 invalid_credential."""
    t, _ = disc
    resp = t.http("GET", "/tools")
    assert resp.status == 401
    assert resp.code == "invalid_credential"


@case("SMK-AGT-006", area="AGT", kind="positive", covers=["agent.GET./models"])
def test_models_is_acl_filtered_model_kind_only(disc):
    """docs/reference/wire-contract.md#get-models--kindmodel-discovery — same shape as /tools but kind=model only, ACL-filtered."""
    t, agent = disc
    resp = t.http("GET", "/models", token=agent["token"])
    assert resp.status == 200
    assert {e["name"] for e in resp.json["models"]} == {"agt-d-model1"}


@case(
    "SMK-AGT-007",
    area="AGT",
    kind="refusal",
    covers=["agent.GET./models"],
    codes=["invalid_credential"],
)
def test_models_wrong_bearer_is_401(disc):
    """docs/reference/error-envelope.md#the-type--code-matrix — any bearer failure is a uniform 401 invalid_credential."""
    t, _ = disc
    resp = t.http("GET", "/models", token=BAD_BEARER)
    assert resp.status == 401
    assert resp.code == "invalid_credential"


@pytest.fixture(scope="module")
def seeded_codex(target_factory):
    """A daemon whose seed catalog holds the codex model (shaped like
    seed/catalog.yaml, upstream .../backend-api/codex, never called) and an agent
    granted only that model."""
    import shutil
    import tempfile

    from fakes.agt_support import codex_seed, sealing_key, write_seed

    up = Upstream()
    seed_dir = Path(tempfile.mkdtemp(prefix="agt-disc-seed-"))
    seed = write_seed(seed_dir, [codex_seed(up)])
    t = target_factory(label="agt-discovery-codex", upstream=False,
                       env={"LOCKSMITH_OAUTH_SEALING_KEY": sealing_key(),
                            "LOCKSMITH_SEED_PATH": str(seed)})
    agent = enrol(t, "qa-agt-seeded-codex", ["codex"],
                  {"codex": ["--oauth-session", "default"]})
    yield t, agent, up
    up.close()
    shutil.rmtree(seed_dir, ignore_errors=True)


@case("SMK-AGT-023", area="AGT", kind="positive",
      covers=["agent.GET./skill", "agent.GET./models"])
def test_seeded_codex_model_gets_the_codex_service_guide(seeded_codex):
    """docs/reference/skill-reference.md#service-guides — an agent granted only the
    seeded codex model sees it in a Model connections table of its personalized
    /skill, with a service guide line and the locksmith-codex skill inlined once
    (AGENT-414 F-004, AGENT-426: before 3.0.0 this agent got no codex guidance).
    The upstream is never called."""
    t, agent, up = seeded_codex
    models = t.http("GET", "/models", token=agent["token"])
    assert models.status == 200, models.text
    codex = {e["name"]: e for e in models.json["models"]}["codex"]
    assert codex["service"] == "codex" and codex["skill"] == "/skill/locksmith-codex"

    resp = t.http("GET", "/skill", token=agent["token"])
    assert resp.status == 200, resp.text
    assert resp.headers.get("cache-control") == "private, no-cache, no-store"
    personal = resp.text.split("## Personalized for", 1)[1]
    assert "#### Model connections" in personal, personal
    assert "| `codex` |" in personal
    assert "Service guide: `/skill/locksmith-codex`" in personal
    assert personal.count("\n## Service guide: Codex\n") == 1, personal
    guide = personal.split("\n## Service guide: Codex\n", 1)[1]
    for line in ("POST /api/<route>/responses", "`OpenAI-Beta`: forced to",
                 "413 `codex_body_too_large`"):
        assert line in guide, line
    assert "No tools currently available" not in personal
    assert "\n## Service guide:" not in t.http("GET", "/skill").text
    assert up.count() == 0, "discovery called the upstream"
