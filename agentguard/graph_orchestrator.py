"""State-graph multi-agent orchestration engine backed by LangGraph when installed.

Topology compiled into StateGraph:
    START -> intake -> admission_gate
          -> (admit) planner -> workers -> critic
          -> (recheck) recheck_workers -> critic_final -> host_verify -> exit_gate -> END
          -> (finalize) host_verify -> exit_gate -> END
          -> (skip_to_exit when empty/unadmitted) host_verify -> exit_gate -> END

When `langgraph` is installed and enabled (`preferred_backend` in ("auto", "langgraph")),
execution compiles and runs a real `langgraph.graph.StateGraph` with
`MemorySaver` thread-scoped checkpointing and Mermaid graph export.
When `langgraph` is unavailable (e.g. zero-dependency Python 3.9 stdlib / .pyz),
`FallbackStateGraph` executes the exact same nodes, conditional edges, and
checkpoint trace schema without requiring third-party packages.
"""
from __future__ import annotations

from copy import deepcopy
from importlib import metadata as importlib_metadata
import time
from typing import Any, TypedDict

try:
    from langgraph.graph import END as LG_END, START as LG_START, StateGraph as LGStateGraph
    from langgraph.checkpoint.memory import MemorySaver as LGMemorySaver
    _LANGGRAPH_AVAILABLE = True
    try:
        _LANGGRAPH_VERSION = importlib_metadata.version("langgraph")
    except Exception:
        _LANGGRAPH_VERSION = "installed"
except Exception:
    LG_END = "__end__"
    LG_START = "__start__"
    LGStateGraph = None
    LGMemorySaver = None
    _LANGGRAPH_AVAILABLE = False
    _LANGGRAPH_VERSION = None


def langgraph_status():
    """Honest runtime probe of LangGraph availability."""
    return {
        "langgraph_available": _LANGGRAPH_AVAILABLE,
        "langgraph_version": _LANGGRAPH_VERSION,
        "default_backend": "langgraph" if _LANGGRAPH_AVAILABLE else "stdlib_fallback",
        "supported_backends": ["langgraph", "stdlib_fallback"] if _LANGGRAPH_AVAILABLE else ["stdlib_fallback"],
        "install_hint": 'pip install ".[langgraph]"',
    }


class OrchestrationGraphState(TypedDict, total=False):
    run_id: str
    policy_id: str
    policy_version: int
    backend: str
    admitted: bool
    admission_gate: dict[str, Any]
    exit_gate: dict[str, Any]
    tasks: list[dict[str, Any]]
    recheck_tasks: list[dict[str, Any]]
    allow_recheck: bool
    node_trace: list[dict[str, Any]]


DEFAULT_MERMAID = "\n".join([
    "graph TD;",
    "  __start__ --> intake;",
    "  intake --> admission_gate;",
    "  admission_gate -.->|admit| planner;",
    "  admission_gate -.->|bypass| host_verify;",
    "  planner --> workers;",
    "  workers --> critic;",
    "  critic -.->|recheck| recheck_workers;",
    "  critic -.->|finalize| host_verify;",
    "  recheck_workers --> critic_final;",
    "  critic_final --> host_verify;",
    "  host_verify --> exit_gate;",
    "  exit_gate --> __end__;",
])


class FallbackStateGraph:
    """Zero-dependency StateGraph executor mirroring LangGraph's compile/invoke API."""

    def __init__(self):
        self._nodes = {}
        self._edges = {}
        self._conditionals = {}

    def add_node(self, name, fn):
        self._nodes[name] = fn

    def add_edge(self, src, dst):
        self._edges[src] = dst

    def add_conditional_edges(self, src, router, mapping):
        self._conditionals[src] = (router, dict(mapping))

    def compile(self):
        return _CompiledFallbackGraph(self._nodes, self._edges, self._conditionals)


class _CompiledFallbackGraph:
    def __init__(self, nodes, edges, conditionals):
        self._nodes = dict(nodes)
        self._edges = dict(edges)
        self._conditionals = dict(conditionals)
        self.checkpoints = []

    def invoke(self, initial_state, config=None):
        state = dict(initial_state)
        current = self._edges.get(LG_START, LG_END)
        steps = 0
        self.checkpoints = []
        while current != LG_END:
            steps += 1
            if steps > 32:
                raise RuntimeError("状态图执行步数超限")
            patch = self._nodes[current](state)
            if isinstance(patch, dict):
                state.update(patch)
            self.checkpoints.append({"step": steps, "node": current})
            if current in self._conditionals:
                router, mapping = self._conditionals[current]
                branch = router(state)
                current = mapping[branch]
            else:
                current = self._edges.get(current, LG_END)
        return state


def execute_orchestration_graph(
    *,
    run_id,
    policy,
    on_intake,
    on_admission,
    on_plan,
    on_workers,
    on_critic,
    on_recheck_workers,
    on_critic_final,
    on_host_verify,
    on_exit,
    preferred_backend="auto",
):
    """Compile and execute the host-bounded multi-agent orchestration StateGraph."""
    want_langgraph = preferred_backend in ("auto", "langgraph") and _LANGGRAPH_AVAILABLE
    backend = "langgraph" if want_langgraph else "stdlib_fallback"
    policy_id = (policy or {}).get("id", "POL-baseline-v1")
    policy_version = int((policy or {}).get("version", 1))
    allow_recheck = bool(((policy or {}).get("collaboration") or {}).get("enable_critic_recheck", True))

    def _trace(state, node_name, started, status="ok", detail=None):
        entries = list(state.get("node_trace") or [])
        entry = {
            "step": len(entries) + 1,
            "node": node_name,
            "status": status,
            "backend": backend,
            "elapsed_ms": round((time.monotonic() - started) * 1000, 3),
        }
        if detail:
            entry["detail"] = detail
        entries.append(entry)
        return entries

    def intake_node(state):
        t0 = time.monotonic()
        on_intake()
        return {"node_trace": _trace(state, "intake", t0)}

    def admission_node(state):
        t0 = time.monotonic()
        gate = on_admission()
        admitted = bool(gate.get("admitted", True))
        return {
            "admitted": admitted,
            "admission_gate": gate,
            "node_trace": _trace(state, "admission_gate", t0, detail=gate.get("decision")),
        }

    def route_after_admission(state):
        gate = state.get("admission_gate") or {}
        if gate.get("bypass_workers"):
            return "bypass"
        return "admit"

    def planner_node(state):
        t0 = time.monotonic()
        tasks = on_plan()
        return {
            "tasks": tasks,
            "node_trace": _trace(state, "planner", t0, detail=f"{len(tasks)} tasks"),
        }

    def workers_node(state):
        t0 = time.monotonic()
        on_workers(state.get("tasks") or [])
        return {"node_trace": _trace(state, "workers", t0)}

    def critic_node(state):
        t0 = time.monotonic()
        checks = on_critic(bool(state.get("allow_recheck", True)))
        return {
            "recheck_tasks": checks or [],
            "node_trace": _trace(state, "critic", t0, detail=f"{len(checks or [])} rechecks"),
        }

    def route_after_critic(state):
        return "recheck" if (state.get("recheck_tasks") or []) else "finalize"

    def recheck_workers_node(state):
        t0 = time.monotonic()
        on_recheck_workers(state.get("recheck_tasks") or [])
        return {"node_trace": _trace(state, "recheck_workers", t0)}

    def critic_final_node(state):
        t0 = time.monotonic()
        on_critic_final()
        return {"node_trace": _trace(state, "critic_final", t0)}

    def host_verify_node(state):
        t0 = time.monotonic()
        on_host_verify()
        return {"node_trace": _trace(state, "host_verify", t0)}

    def exit_node(state):
        t0 = time.monotonic()
        gate = on_exit()
        return {
            "exit_gate": gate,
            "node_trace": _trace(state, "exit_gate", t0, detail=gate.get("decision")),
        }

    builder = LGStateGraph(OrchestrationGraphState) if want_langgraph else FallbackStateGraph()
    builder.add_node("intake", intake_node)
    builder.add_node("admission_gate", admission_node)
    builder.add_node("planner", planner_node)
    builder.add_node("workers", workers_node)
    builder.add_node("critic", critic_node)
    builder.add_node("recheck_workers", recheck_workers_node)
    builder.add_node("critic_final", critic_final_node)
    builder.add_node("host_verify", host_verify_node)
    builder.add_node("exit_gate", exit_node)

    builder.add_edge(LG_START, "intake")
    builder.add_edge("intake", "admission_gate")
    builder.add_conditional_edges(
        "admission_gate",
        route_after_admission,
        {"admit": "planner", "bypass": "host_verify"},
    )
    builder.add_edge("planner", "workers")
    builder.add_edge("workers", "critic")
    builder.add_conditional_edges(
        "critic",
        route_after_critic,
        {"recheck": "recheck_workers", "finalize": "host_verify"},
    )
    builder.add_edge("recheck_workers", "critic_final")
    builder.add_edge("critic_final", "host_verify")
    builder.add_edge("host_verify", "exit_gate")
    builder.add_edge("exit_gate", LG_END)

    initial_state = {
        "run_id": str(run_id),
        "policy_id": policy_id,
        "policy_version": policy_version,
        "backend": backend,
        "allow_recheck": allow_recheck,
        "tasks": [],
        "recheck_tasks": [],
        "node_trace": [],
    }

    thread_id = f"agentguard-{run_id}"
    mermaid = DEFAULT_MERMAID
    checkpoint_count = 0

    if want_langgraph:
        checkpointer = LGMemorySaver()
        compiled = builder.compile(checkpointer=checkpointer)
        config = {"configurable": {"thread_id": thread_id}}
        final_state = compiled.invoke(initial_state, config=config)
        try:
            history = list(compiled.get_state_history(config))
            checkpoint_count = len(history)
        except Exception:
            checkpoint_count = len(final_state.get("node_trace") or [])
        try:
            mermaid = compiled.get_graph().draw_mermaid()
        except Exception:
            mermaid = DEFAULT_MERMAID
    else:
        compiled = builder.compile()
        final_state = compiled.invoke(initial_state)
        checkpoint_count = len(compiled.checkpoints)

    return {
        "backend": backend,
        "langgraph_available": _LANGGRAPH_AVAILABLE,
        "langgraph_version": _LANGGRAPH_VERSION,
        "thread_id": thread_id,
        "checkpoint_count": checkpoint_count,
        "policy_id": policy_id,
        "policy_version": policy_version,
        "node_trace": deepcopy(final_state.get("node_trace") or []),
        "admission_gate": deepcopy(final_state.get("admission_gate")),
        "exit_gate": deepcopy(final_state.get("exit_gate")),
        "mermaid": mermaid,
    }
