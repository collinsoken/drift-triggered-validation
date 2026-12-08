"""graph.py — Agent 4's LangGraph wiring (thin over agent/agent4/nodes.py).

The shared, locked PipelineState IS the graph state, so the one typed object the whole project passes
around flows through the graph unchanged; node functions return partial updates that LangGraph merges.

Shape (bounded hybrid — linear by default, with a capped refine loop):
    START -> recon -> enumerate -> validate -> (route) -> refine -> enumerate   (capped loop)
    and (route) -> aggregate -> END   is the usual, linear exit.

The refine edge loops back to enumerate; route_after_validate caps it at MAX_ITERATIONS and only takes
it when a pass is unresolved AND a model is available (see nodes.route_after_validate). Deps (the live
PMapper graph / S3 client / AWS bundle / model) are injected via functools.partial so the compiled
graph is pure wiring and every node stays independently testable.
"""
from __future__ import annotations

from functools import partial

from langgraph.graph import START, END, StateGraph

from agent.state import PipelineState
from agent.agent4.nodes import (
    AgentDeps, RECON, ENUMERATE, VALIDATE, REFINE, AGGREGATE,
    recon_node, enumerate_node, validate_node, refine_node, aggregate_node, route_after_validate,
)


def build_graph(deps: AgentDeps):
    """Compile the Agent-4 pipeline for a given set of dependencies."""
    g = StateGraph(PipelineState)
    g.add_node(RECON, partial(recon_node, deps=deps))
    g.add_node(ENUMERATE, partial(enumerate_node, deps=deps))
    g.add_node(VALIDATE, partial(validate_node, deps=deps))
    g.add_node(REFINE, partial(refine_node, deps=deps))
    g.add_node(AGGREGATE, partial(aggregate_node, deps=deps))

    g.add_edge(START, RECON)
    g.add_edge(RECON, ENUMERATE)
    g.add_edge(ENUMERATE, VALIDATE)
    g.add_conditional_edges(VALIDATE, partial(route_after_validate, deps=deps),
                            {REFINE: REFINE, AGGREGATE: AGGREGATE})
    g.add_edge(REFINE, ENUMERATE)
    g.add_edge(AGGREGATE, END)
    return g.compile()


def run_pipeline(state: PipelineState, deps: AgentDeps) -> PipelineState:
    """Run one drift event through the compiled graph and return the final PipelineState.

    Normalises LangGraph's output (a dict or the pydantic model, depending on version) back to a
    PipelineState so callers always get the typed object with final_verdict populated.
    """
    out = build_graph(deps).invoke(state)
    return out if isinstance(out, PipelineState) else PipelineState.model_validate(out)
