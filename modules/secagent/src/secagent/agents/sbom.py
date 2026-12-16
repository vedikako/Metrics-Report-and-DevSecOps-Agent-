"""SBOM agent: inventory manifests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from secagent.tools.manifests import inventory_repo


def run(state: dict[str, Any], agent_input: dict[str, Any]) -> dict[str, Any]:
    repo = Path(agent_input.get("repo") or state.get("repo") or ".")
    components = inventory_repo(repo)
    return {"sbom": {"components": components}}
