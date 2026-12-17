"""LangGraph orchestrator: only the router has conditional edges."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal, TypedDict

from langgraph.graph import END, START, StateGraph

from secagent.llm import LlmClient, load_prompt, reset_current_llm, set_current_llm
from secagent.policy import check_call, load_policy
from secagent.registry import Registry, build_default_registry
from secagent.state import apply_agent_patch, save_state, state_digest

MAX_STEPS_DEFAULT = 12
ROUTER_SCHEMA = {"action": None, "agent": None, "reason": None, "input": None}
DEGRADED_ORDER = ["sbom", "vuln", "license", "remediate", "upgrade", "verify", "report"]


class GraphState(TypedDict, total=False):
    run_state: dict[str, Any]
    run_dir: str
    route: str
    finished: bool


def _max_steps(policy: dict[str, Any]) -> int:
    return int(policy.get("max_steps") or MAX_STEPS_DEFAULT)


def degraded_run(
    run_state: dict[str, Any],
    registry: Registry,
    run_dir: Path,
    llm: LlmClient | None = None,
) -> dict[str, Any]:
    """Fixed safe order used only after two router failures. Not graph edges."""
    token = set_current_llm(llm)
    try:
        return _degraded_run(run_state, registry, run_dir)
    finally:
        reset_current_llm(token)


def _degraded_run(
    run_state: dict[str, Any],
    registry: Registry,
    run_dir: Path,
) -> dict[str, Any]:
    run_state["degraded"] = True
    run_state["last_error"] = "router failed twice; entering degraded order"
    for name in DEGRADED_ORDER:
        entry = registry.get(name)
        if entry is None:
            continue
        err = check_call(name, run_state)
        if err:
            run_state["last_error"] = err
            continue
        agent_input = {"repo": run_state.get("repo"), "run_dir": str(run_dir)}
        patch = entry.fn(run_state, agent_input)
        apply_agent_patch(run_state, name, patch, reason="degraded order", agent_input=agent_input)
    # Ensure report exists and mentions degraded
    if registry.get("report") is not None and not run_state.get("report_path"):
        entry = registry.get("report")
        assert entry is not None
        agent_input = {"repo": run_state.get("repo"), "run_dir": str(run_dir)}
        patch = entry.fn(run_state, agent_input)
        apply_agent_patch(run_state, "report", patch, reason="degraded report", agent_input=agent_input)
    # Re-write report so degraded flag is visible even if report ran mid-sequence
    if run_state.get("report_path"):
        from secagent.agents.report import render_report

        Path(run_state["report_path"]).write_text(render_report(run_state), encoding="utf-8")
    return run_state


def build_graph(
    registry: Registry | None = None,
    llm: LlmClient | None = None,
    policy: dict[str, Any] | None = None,
):
    registry = registry or build_default_registry()
    llm = llm or LlmClient()
    policy = policy or load_policy()
    max_steps = _max_steps(policy)
    system_prompt = load_prompt("route", llm.repo_root)

    def persist(gs: GraphState) -> None:
        run_dir = Path(gs["run_dir"])
        save_state(run_dir / "state.json", gs["run_state"])

    def router_node(gs: GraphState) -> GraphState:
        run_state = gs["run_state"]
        run_dir = Path(gs["run_dir"])

        if run_state.get("step_count", 0) >= max_steps:
            gs["route"] = "finish"
            gs["finished"] = True
            persist(gs)
            return gs

        catalog = "\n".join(registry.catalog_lines())
        digest = state_digest(run_state)
        user = (
            "Agent catalog (name: description):\n"
            f"{catalog}\n\n"
            f"State digest:\n{json.dumps(digest, indent=2)}\n\n"
            f"Last error: {run_state.get('last_error')!r}\n"
        )

        decision, err = llm.complete_json(system_prompt, user, schema_hint=ROUTER_SCHEMA)
        if decision is None:
            run_state["router_failures"] = int(run_state.get("router_failures", 0)) + 1
            run_state["last_error"] = err or "router returned no JSON"
            if run_state["router_failures"] >= 2:
                gs["route"] = "degrade"
                persist(gs)
                return gs
            # One more router turn after a failed complete_json (retry already inside client)
            decision, err = llm.complete_json(
                system_prompt,
                user + f"\nRouter error: {run_state['last_error']}",
                schema_hint=ROUTER_SCHEMA,
            )
            if decision is None:
                run_state["router_failures"] = int(run_state.get("router_failures", 0)) + 1
                run_state["last_error"] = err or "router retry failed"
                gs["route"] = "degrade" if run_state["router_failures"] >= 2 else "finish"
                persist(gs)
                return gs

        action = (decision.get("action") or "").lower()
        agent = (decision.get("agent") or "").strip()
        reason = decision.get("reason") or ""
        agent_input = decision.get("input") if isinstance(decision.get("input"), dict) else {}

        if action == "finish":
            gs["route"] = "finish"
            gs["finished"] = True
            persist(gs)
            return gs

        if action != "call":
            return _router_reject(gs, f"invalid action {action!r}")

        if agent not in registry:
            return _router_reject(gs, f"unknown agent {agent!r}")

        policy_err = check_call(agent, run_state)
        if policy_err:
            return _router_reject(gs, policy_err)

        # Stash decision for the agent node
        run_state["_pending"] = {
            "agent": agent,
            "reason": reason,
            "input": agent_input,
        }
        run_state["router_failures"] = 0
        gs["route"] = agent
        persist(gs)
        return gs

    def _router_reject(gs: GraphState, message: str) -> GraphState:
        run_state = gs["run_state"]
        run_state["last_error"] = message
        run_state["router_failures"] = int(run_state.get("router_failures", 0)) + 1
        # Retry once: call LLM again with the error
        if run_state["router_failures"] == 1:
            catalog = "\n".join(registry.catalog_lines())
            digest = state_digest(run_state)
            user = (
                "Agent catalog (name: description):\n"
                f"{catalog}\n\n"
                f"State digest:\n{json.dumps(digest, indent=2)}\n\n"
                f"Last error: {message!r}\n"
                "Choose a registered agent that satisfies policy, or finish.\n"
            )
            decision, err = llm.complete_json(system_prompt, user, schema_hint=ROUTER_SCHEMA)
            if decision is not None:
                action = (decision.get("action") or "").lower()
                agent = (decision.get("agent") or "").strip()
                reason = decision.get("reason") or ""
                agent_input = decision.get("input") if isinstance(decision.get("input"), dict) else {}
                if action == "finish":
                    gs["route"] = "finish"
                    gs["finished"] = True
                    persist(gs)
                    return gs
                if action == "call" and agent in registry and check_call(agent, run_state) is None:
                    run_state["_pending"] = {
                        "agent": agent,
                        "reason": reason,
                        "input": agent_input,
                    }
                    run_state["router_failures"] = 0
                    run_state["last_error"] = None
                    gs["route"] = agent
                    persist(gs)
                    return gs
                run_state["last_error"] = (
                    err
                    or check_call(agent, run_state)
                    or (f"unknown agent {agent!r}" if agent not in registry else "retry rejected")
                )
                run_state["router_failures"] = 2
        if run_state["router_failures"] >= 2:
            gs["route"] = "degrade"
        else:
            gs["route"] = "finish"
        persist(gs)
        return gs

    def make_agent_node(name: str):
        def _node(gs: GraphState) -> GraphState:
            run_state = gs["run_state"]
            run_dir = Path(gs["run_dir"])
            pending = run_state.pop("_pending", None) or {
                "agent": name,
                "reason": "",
                "input": {},
            }
            entry = registry.get(name)
            assert entry is not None
            agent_input = dict(pending.get("input") or {})
            agent_input.setdefault("repo", run_state.get("repo"))
            agent_input.setdefault("run_dir", str(run_dir))
            token = set_current_llm(llm)
            try:
                patch = entry.fn(run_state, agent_input)
            finally:
                reset_current_llm(token)
            apply_agent_patch(
                run_state,
                name,
                patch,
                reason=pending.get("reason") or "",
                agent_input=agent_input,
            )
            persist(gs)
            gs["route"] = "router"
            return gs

        return _node

    def degrade_node(gs: GraphState) -> GraphState:
        run_state = gs["run_state"]
        run_dir = Path(gs["run_dir"])
        degraded_run(run_state, registry, run_dir, llm=llm)
        gs["finished"] = True
        gs["route"] = "finish"
        persist(gs)
        return gs

    def finish_node(gs: GraphState) -> GraphState:
        run_state = gs["run_state"]
        run_dir = Path(gs["run_dir"])
        # If we finished without a report but have reportable data, write one.
        if not run_state.get("report_path") and registry.get("report") is not None:
            from secagent.policy import has_reportable

            if has_reportable(run_state):
                entry = registry.get("report")
                assert entry is not None
                agent_input = {"repo": run_state.get("repo"), "run_dir": str(run_dir)}
                patch = entry.fn(run_state, agent_input)
                apply_agent_patch(
                    run_state, "report", patch, reason="auto report on finish", agent_input=agent_input
                )
        persist(gs)
        gs["finished"] = True
        return gs

    builder = StateGraph(GraphState)
    builder.add_node("router", router_node)
    builder.add_node("degrade", degrade_node)
    builder.add_node("finish", finish_node)
    for name in registry.names():
        builder.add_node(name, make_agent_node(name))

    builder.add_edge(START, "router")

    targets: dict[str, Any] = {
        "degrade": "degrade",
        "finish": "finish",
        "router": "router",
    }
    for name in registry.names():
        targets[name] = name

    def route_from_router(gs: GraphState) -> str:
        return gs.get("route") or "finish"

    builder.add_conditional_edges("router", route_from_router, targets)

    # Every agent returns to the router — no agent-to-agent edges.
    for name in registry.names():
        builder.add_edge(name, "router")

    builder.add_edge("degrade", "finish")
    builder.add_edge("finish", END)

    return builder.compile()


def run_scan(
    run_state: dict[str, Any],
    run_dir: Path,
    *,
    registry: Registry | None = None,
    llm: LlmClient | None = None,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    graph = build_graph(registry=registry, llm=llm, policy=policy)
    run_dir.mkdir(parents=True, exist_ok=True)
    save_state(run_dir / "state.json", run_state)
    result = graph.invoke(
        {"run_state": run_state, "run_dir": str(run_dir), "route": "router", "finished": False},
        config={"recursion_limit": 64},
    )
    return result["run_state"]
