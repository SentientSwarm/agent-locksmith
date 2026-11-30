"""AGENT-414 D-008: the four reference pages on agent discovery agree on every
new name and code of the service and skill surface."""

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PAGES = [
    "docs/reference/wire-contract.md",
    "docs/reference/skill-reference.md",
    "docs/agents/http-services.md",
    "docs/reference/cli-reference.md",
]
TERMS = [
    "/skill/{name}",
    '"service"',
    '"skill"',
    "metadata.service",
    "invalid_metadata",
    "Model connections",
    "Service guide",
]


@pytest.mark.parametrize("page", PAGES)
def test_page_names_every_discovery_term(page):
    text = (ROOT / page).read_text()
    missing = [term for term in TERMS if term not in text]
    assert not missing, f"{page} lacks {missing}"
