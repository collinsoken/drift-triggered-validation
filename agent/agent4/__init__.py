"""Agent 4 (Orchestrator / Reporting) — the LangGraph pipeline.

Drives one harness-triggered drift event end-to-end:
    recon (Agent 1) -> enumerate (Agent 2, Option B) -> validate (Agent 3) -> aggregate

Agent 4 OWNS:
  * stage timestamps (StageTimestamp) -> time-to-validated-proof (the Phase-2 clock);
  * the per-scenario aggregation (precedence exploitable > ambiguous > not_exploitable, preserving the
    locked "exploitable iff ANY candidate validates exploitable" rule);
  * the loop-control logic: linear by default, with a capped refine loop (MAX_ITERATIONS=2, state.py)
    that fires ONLY when a pass is unresolved (`ambiguous`) AND a model is available to re-reason.

The node LOGIC lives in agent/agent4/nodes.py as plain (state, deps) functions, so it is unit-testable
offline with fakes exactly like the rest of the project; agent/agent4/graph.py is the thin LangGraph
wiring over those functions. Nothing here calls AWS or an LLM directly — both arrive through AgentDeps.
"""
