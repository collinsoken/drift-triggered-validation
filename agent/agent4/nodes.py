"""nodes.py — Agent 4's node logic as plain (state, deps) functions (framework-free, offline-testable).

Each node takes the shared PipelineState + an AgentDeps bundle and returns a PARTIAL state dict (only
the channels it changes) — the shape LangGraph merges. Keeping them framework-free means the real
orchestration logic is covered by verify_agent4.py without compiling a graph, and graph.py is a thin
wrapper that just calls these.

The nodes are thin over the already-tested agents:
  recon      -> agent1.iam_recon.build_agent1_graph
  enumerate  -> agent2: propose_paths (Option B) if a model is injected, else deterministic enumerate
  validate   -> agent3.dispatch.run_validation per candidate
  aggregate  -> the scenario verdict + final_verdict report
  refine     -> set validation_feedback + bump the iteration counter (the capped loop step)
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from agent.state import MAX_ITERATIONS, PipelineState, StageTimestamp
from agent.agent1.iam_recon import build_agent1_graph
from agent.agent2.attack_paths import enumerate_paths
from agent.agent2.llm_proposer import propose_paths
from agent.agent3 import dispatch
import agent.agent3.validators  # noqa: F401 — DO NOT REMOVE: registers the five validators + novel
#                                  fallback into dispatch.VALIDATORS via import side effect

# Node ids (also the LangGraph node names).
RECON, ENUMERATE, VALIDATE, REFINE, AGGREGATE = "recon", "enumerate", "validate", "refine", "aggregate"


def _utcnow() -> datetime:
    """Timezone-aware UTC now; the default node clock (injectable via AgentDeps for timing tests)."""
    return datetime.now(timezone.utc)


@dataclass
class AgentDeps:
    """Everything the nodes need, injected so the graph is offline-testable with fakes.

    Live: pmapper_graph = a PMapper Graph from build_full_graph_live; s3_client = a boto3 S3 client;
    aws = an AwsClients bundle; llm = a real model adapter (or None for the deterministic pipeline).
    Tests pass fakes for all of these.
    """
    pmapper_graph: Any                                   # PMapper Graph (live) / synthetic graph (test)
    s3_client: Any                                       # boto3 s3 client (live) / FakeS3 (test)
    aws: Any                                             # AwsClients (live) / FakeAws (test)
    sandbox_prefix: str
    llm: Optional[Callable[[str], str]] = None           # None => deterministic Agent 2 (no refine)
    clock: Callable[[], datetime] = _utcnow              # injectable for deterministic timing tests


def aggregate_verdict(verdicts) -> str:
    """Collapse a scenario's per-path verdicts into one, by precedence
    exploitable > ambiguous > not_exploitable. This precedence is what encodes the core rule "a
    scenario is exploitable iff ANY of its paths validates exploitable", with ambiguous ranked above
    a clean negative so an unresolved path is never reported as safe."""
    vs = set(verdicts)
    if "exploitable" in vs:
        return "exploitable"
    if "ambiguous" in vs:
        return "ambiguous"
    return "not_exploitable"


def _stamp(state: PipelineState, deps: AgentDeps, stage: str, started: datetime, completed: datetime):
    """Append one StageTimestamp to the running list (returned, not mutated in place, so it merges as a
    partial-state update). Stage timing feeds the time-to-validated-proof metric."""
    return state.timestamps + [StageTimestamp(stage=stage, started_at=started, completed_at=completed)]


# ---------------------------------------------------------------------------
# recon (Agent 1)
# ---------------------------------------------------------------------------
def recon_node(state: PipelineState, deps: AgentDeps) -> dict:
    """Run Agent 1: build the PermissionGraph for the drift event and attach it to state, stamping the
    recon stage. Returns the partial state (graph + timestamps + status)."""
    started = deps.clock()
    pg, _unresolved = build_agent1_graph(deps.pmapper_graph, state.drift_event,
                                         deps.s3_client, deps.sandbox_prefix)
    completed = deps.clock()
    return {"permission_graph": pg,
            "timestamps": _stamp(state, deps, "recon", started, completed),
            "status": "recon_done"}


# ---------------------------------------------------------------------------
# enumerate (Agent 2, Option B)
# ---------------------------------------------------------------------------
def _serialize_path(p) -> dict:
    """Compact, JSON-safe view of a CandidatePath — used to preserve the LLM's RAW proposals."""
    return {"grid_cell": p.grid_cell, "target_arn": p.assertion_spec.target_arn,
            "rationale": p.rationale,
            "steps": [{"action": s.action, "resource_arn": s.resource_arn, "principal": s.principal}
                      for s in p.steps]}


def enumerate_node(state: PipelineState, deps: AgentDeps) -> dict:
    """Run Agent 2: produce candidate paths. With a model injected, use Option B (propose_paths) and
    record a provenance entry for THIS pass in an append-only trail (so a refine loop's earlier
    attempts, and the model's raw proposals, stay visible rather than being overwritten); without a
    model, use the deterministic enumerator and record no LLM provenance. Returns the partial state."""
    started = deps.clock()
    fv = dict(state.final_verdict or {})
    if deps.llm is not None:
        pr = propose_paths(state, deps.llm)          # build_prompt reads state.validation_feedback (refine)
        paths = pr.paths
        # One provenance record PER PASS, keyed by the iteration counter, kept in an append-only trail —
        # so a refine loop's earlier attempts are NOT overwritten (the whole point of keeping the loop:
        # the model's shortcomings stay visible). `llm_proposed` is the model's RAW parsed proposals,
        # retained even on a guard fallback, so the trail matches the raw prompt/response log.
        entry = {"iteration": state.iteration, "source": pr.source,
                 "proposed": pr.proposed, "accepted": pr.accepted,
                 "accepted_cells": [p.grid_cell for p in pr.paths] if pr.source == "llm" else [],
                 "rejected_cells": list(pr.rejected_cells), "used_fallback": pr.used_fallback,
                 "agrees_with_deterministic": pr.agrees_with_deterministic,
                 "llm_error": pr.llm_error,
                 "llm_proposed": [_serialize_path(p) for p in pr.llm_proposed]}
        trail = list(fv.get("provenance_trail") or [])
        trail.append(entry)
        fv["provenance_trail"] = trail
        fv["provenance"] = entry                      # last pass, kept for back-compat / quick read
    else:
        paths = enumerate_paths(state)               # deterministic baseline — no LLM provenance
        fv.setdefault("provenance", None)
    completed = deps.clock()
    return {"candidate_paths": paths,
            "final_verdict": fv,
            "timestamps": _stamp(state, deps, f"enumerate_i{state.iteration}", started, completed),
            "status": "enumerate_done"}


# ---------------------------------------------------------------------------
# validate (Agent 3)
# ---------------------------------------------------------------------------
def validate_node(state: PipelineState, deps: AgentDeps) -> dict:
    """Run Agent 3 on every candidate path: dispatch each to its validator and collect the typed
    ValidationResults, stamping the validate stage. Returns the partial state."""
    started = deps.clock()
    results = [dispatch.run_validation(p, deps.aws) for p in state.candidate_paths]
    completed = deps.clock()
    return {"validation_results": results,
            "timestamps": _stamp(state, deps, f"validate_i{state.iteration}", started, completed),
            "status": "validate_done"}


# ---------------------------------------------------------------------------
# route after validate: refine (capped loop) or aggregate
# ---------------------------------------------------------------------------
def route_after_validate(state: PipelineState, deps: AgentDeps) -> str:
    """Fire the refine loop ONLY when this pass is unresolved (`ambiguous`), a model is available to
    re-reason (deterministic-only has nothing to refine with), and we are under the iteration cap.
    Otherwise finish. This is the bounded-hybrid shape (linear for the 5 scripted cells; capped refine
    for novel/ambiguous only), MAX_ITERATIONS from state.py."""
    provisional = aggregate_verdict([r.verdict for r in state.validation_results])
    if provisional == "ambiguous" and deps.llm is not None and state.iteration < MAX_ITERATIONS:
        return REFINE
    return AGGREGATE


# ---------------------------------------------------------------------------
# refine (the capped loop step): set feedback, bump iteration, clear last results
# ---------------------------------------------------------------------------
def build_feedback(state: PipelineState) -> str:
    """Compose the feedback the next enumeration sees (surfaced into the prompt by build_prompt)."""
    amb = [r for r in state.validation_results if r.verdict == "ambiguous"]
    prov = (state.final_verdict or {}).get("provenance") or {}
    bits = ["The previous attempt did not resolve exploitability (verdict=ambiguous)."]
    if amb:
        bits.append("Unresolved path(s): " + "; ".join(f"{r.path_id}: {r.evidence}" for r in amb[:3]))
    if prov.get("rejected_cells"):
        bits.append("These proposed grid_cells were rejected by the guard as inconsistent with what "
                    "drifted: " + ", ".join(prov["rejected_cells"]) + ". Do not repeat them.")
    if prov.get("llm_error"):
        bits.append(f"The model errored last time: {prov['llm_error']}.")
    bits.append("Re-examine ONLY the drifted resource(s) in scoped_to and propose a grid_cell that fits "
                "them; if truly none of the catalogue applies, return an empty array [].")
    return " ".join(bits)


def refine_node(state: PipelineState, deps: AgentDeps) -> dict:
    """The capped-loop step: record feedback for the next enumeration, bump the iteration counter, and
    clear the last pass's results so validate starts fresh. Reached only via route_after_validate, which
    enforces the MAX_ITERATIONS cap. Returns the partial state."""
    now = deps.clock()
    return {"validation_feedback": build_feedback(state),
            "iteration": state.iteration + 1,
            "validation_results": [],                 # fresh for the next validate pass
            "timestamps": _stamp(state, deps, f"refine_i{state.iteration}", now, now),
            "status": f"refining_i{state.iteration + 1}"}


# ---------------------------------------------------------------------------
# aggregate: the per-scenario verdict + the final_verdict report
# ---------------------------------------------------------------------------
def aggregate_node(state: PipelineState, deps: AgentDeps) -> dict:
    """Produce the final report: collapse the per-path verdicts into the scenario verdict (by
    precedence), pick a decisive path to cite (prefer exploitable, then ambiguous, else the first),
    compute time-to-validated-proof as the last proof completion measured from the drift at t=0, and
    record per-stage durations. Returns the partial state with the completed final_verdict."""
    now = deps.clock()
    results = state.validation_results
    verdicts = [r.verdict for r in results]
    scenario = aggregate_verdict(verdicts)

    decisive = None
    for want in ("exploitable", "ambiguous"):
        decisive = next((r for r in results if r.verdict == want), None)
        if decisive is not None:
            break
    if decisive is None and results:
        decisive = results[0]

    # time-to-validated-proof: the moment the last proof completed, measured from drift injection (t=0).
    drift_ts = state.drift_event.timestamp
    proof_ts = max((r.completed_at for r in results), default=None)
    drift_to_proof = (proof_ts - drift_ts).total_seconds() if proof_ts is not None else None

    fv = dict(state.final_verdict or {})
    fv.update({
        "run_id": state.run_id,
        "scenario_verdict": scenario,
        "decisive_path_id": decisive.path_id if decisive else None,
        "evidence": decisive.evidence if decisive else "no candidate paths produced.",
        "n_candidates": len(state.candidate_paths),
        "verdicts": verdicts,
        "iterations": state.iteration,
        "drift_to_proof_seconds": drift_to_proof,
        "stages": [{"stage": t.stage,
                    "seconds": (t.completed_at - t.started_at).total_seconds()}
                   for t in state.timestamps],
    })
    return {"final_verdict": fv,
            "timestamps": _stamp(state, deps, "aggregate", now, now),
            "status": "complete"}
