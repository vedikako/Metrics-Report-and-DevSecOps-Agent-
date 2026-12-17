"""Agent registry: name, natural-language description, callable."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable


AgentFn = Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]]


@dataclass(frozen=True)
class AgentEntry:
    name: str
    description: str
    fn: AgentFn


class Registry:
    def __init__(self) -> None:
        self._agents: dict[str, AgentEntry] = {}

    def register(self, name: str, description: str, fn: AgentFn) -> None:
        if not name or not description:
            raise ValueError("agent name and description are required")
        self._agents[name] = AgentEntry(name=name, description=description, fn=fn)

    def get(self, name: str) -> AgentEntry | None:
        return self._agents.get(name)

    def names(self) -> list[str]:
        return list(self._agents.keys())

    def catalog_lines(self) -> list[str]:
        return [f"{e.name}: {e.description}" for e in self._agents.values()]

    def items(self) -> list[AgentEntry]:
        return list(self._agents.values())

    def __contains__(self, name: str) -> bool:
        return name in self._agents


def build_default_registry() -> Registry:
    from secagent.agents import license as license_agent
    from secagent.agents import remediate as remediate_agent
    from secagent.agents import report as report_agent
    from secagent.agents import sbom as sbom_agent
    from secagent.agents import upgrade as upgrade_agent
    from secagent.agents import verify as verify_agent
    from secagent.agents import vuln as vuln_agent

    reg = Registry()
    reg.register(
        "sbom",
        "inventory third-party libraries and versions from dependency manifests",
        sbom_agent.run,
    )
    reg.register(
        "vuln",
        "look up known CVEs and CVSS for each SBOM component",
        vuln_agent.run,
    )
    reg.register(
        "license",
        "flag licenses that are problematic for a proprietary product",
        license_agent.run,
    )
    reg.register(
        "remediate",
        "propose manifest upgrades that remove found CVEs, using only fixed versions supplied by tools",
        remediate_agent.run,
    )
    reg.register(
        "upgrade",
        "apply an approved remediation plan to manifests on a new git branch",
        upgrade_agent.run,
    )
    reg.register(
        "verify",
        "run the project test command and re-scan manifest pins against the vulnerability cache; roll back the branch if tests fail or the cache still reports CVEs",
        verify_agent.run,
    )
    reg.register(
        "report",
        "summarize actions, remaining risk, and whether a human must merge",
        report_agent.run,
    )
    return reg
