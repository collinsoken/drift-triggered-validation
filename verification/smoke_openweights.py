"""smoke_openweights.py — ONE real call through the open-weights adapter (run on YOUR machine).

Unlike verify_agent2_llm_proposer.py (fully offline), this makes a LIVE call to the pilot model via the
Google API, so it needs network + a key. It proves the end-to-end path works through our own code:
build_prompt -> real Gemma -> parse_paths -> Option-B guard -> ProposalResult, and shows whether Gemma
returned clean, parseable JSON (chat models often wrap the answer in prose, which this surfaces).

RUN (GitBash / any shell):
    pip install google-genai            # the current SDK (replaces the end-of-life google-generativeai)
    export GOOGLE_API_KEY=...          # Windows GitBash: same line works; or `set GOOGLE_API_KEY=...` in cmd
    python verification/smoke_openweights.py

It writes a reproducibility log to pilot_smoke_log.jsonl (one line: model, prompt, response).
"""
from __future__ import annotations

import os as _os
import sys as _sys
from datetime import datetime, timezone

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

from agent.state import (ChangedResource, DriftEvent, GraphEdge, GraphNode, PermissionGraph,
                         PipelineState)
from agent.agent2.llm_proposer import propose_paths
from agent.agent2.llm_client import make_openweights_llm, OPENWEIGHTS_PILOT_MODEL

ACCT = "111111111111"
def ra(short): return f"arn:aws:iam::{ACCT}:role/drift-sandbox-{short}"
TARGET, ENTRY = ra("target"), ra("entry_role")


def cell2_state() -> PipelineState:
    """A cell-2 trust drift: entry_role was added to target's trust policy (the exploitable case)."""
    target = GraphNode(node_id=TARGET, node_type="iam_role",
                       attributes={"is_admin": True, "identity_policies": [],
                                   "trust_policy": {"Version": "2012-10-17", "Statement": [
                                       {"Effect": "Allow", "Principal": {"AWS": ENTRY},
                                        "Action": "sts:AssumeRole"}]}})
    entry = GraphNode(node_id=ENTRY, node_type="iam_role",
                      attributes={"is_admin": False, "identity_policies": []})
    graph = PermissionGraph(nodes=[target, entry],
                            edges=[GraphEdge(source=ENTRY, target=TARGET, relation="STS AssumeRole")],
                            scoped_to=[TARGET])
    drift = DriftEvent(run_id="smoke", timestamp=datetime.now(timezone.utc),
                       changed_resources=[ChangedResource(arn=TARGET, resource_type="iam_role",
                                                          change_type="modified",
                                                          added_principals=[ENTRY])])
    return PipelineState(run_id="smoke", drift_event=drift, permission_graph=graph)


def main() -> int:
    if not (_os.environ.get("GOOGLE_API_KEY") or _os.environ.get("GEMINI_API_KEY")):
        print("Set GOOGLE_API_KEY (or GEMINI_API_KEY) first — this makes a real call to the model.")
        return 2
    state = cell2_state()
    llm = make_openweights_llm(model=OPENWEIGHTS_PILOT_MODEL, log_path="pilot_smoke_log.jsonl")
    print(f"Calling {OPENWEIGHTS_PILOT_MODEL} on one cell-2 trust-drift scenario ...\n")
    r = propose_paths(state, llm)  # degrades to deterministic on any error, so this never crashes

    raw = llm.calls[0].get("response") if llm.calls else None
    print("=" * 72)
    print("RAW MODEL REPLY (first 800 chars):")
    print((raw or llm.calls[0].get("error", "<no reply>"))[:800])
    print("=" * 72)
    print(f"source               : {r.source}            (want 'llm' — 'deterministic' means we fell back)")
    print(f"proposed / accepted  : {r.proposed} / {r.accepted}")
    print(f"paths (grid_cell)    : {[p.grid_cell for p in r.paths]}  (want ['pe_iam_trust'])")
    print(f"agrees_with_determin.: {r.agrees_with_deterministic}")
    print(f"used_fallback        : {r.used_fallback}")
    print(f"llm_error            : {r.llm_error}")
    print("-" * 72)
    clean_json = r.proposed > 0  # parse_paths got >=1 usable item straight out of the reply
    if r.source == "llm" and r.agrees_with_deterministic:
        print("RESULT: PASS — Gemma returned usable JSON and the guarded proposal matched the baseline.")
    elif clean_json:
        print("RESULT: PARTIAL — JSON parsed, but the guard/agreement differs. Inspect the reply above.")
    else:
        print("RESULT: FALLBACK — no usable JSON parsed (chattiness/refusal). Inspect the reply + llm_error.")
    print("Full prompt+response logged to pilot_smoke_log.jsonl")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
