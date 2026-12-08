"""verify_agent4.py — offline checks for Agent 4 (the LangGraph orchestrator). No AWS, no LLM, no network.

Covers both layers:
  * NODE LOGIC (agent/agent4/nodes.py) as plain functions: the aggregation precedence, the refine-loop
    router + cap, and the feedback builder.
  * THE COMPILED GRAPH (agent/agent4/graph.py) end-to-end, driven with a synthetic PMapper graph +
    FakeS3 + FakeAws + a recording fake LLM, so recon -> enumerate -> validate -> (refine) -> aggregate
    runs for real through LangGraph without touching the cloud or a model.

Scenarios exercised end-to-end:
  - cell2 exploitable, deterministic Agent 2  -> scenario exploitable, linear (0 iterations)
  - cell2 exploitable, a guard-valid LLM       -> scenario exploitable, provenance source=llm
  - a `novel` drift, deterministic             -> scenario ambiguous, NO loop (no model to refine with)
  - a `novel` drift, a junk LLM                -> loops to the cap (iterations=2), ambiguous, and the
                                                  refine feedback reaches the next prompt
"""
from __future__ import annotations

import json
import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))  # project root on path

from datetime import datetime, timezone

from principalmapper.common import Graph, Node, Edge
from principalmapper.common.policies import Policy

from agent.state import (ChangedResource, DriftEvent, PermissionGraph, PipelineState,
                         ValidationResult, MAX_ITERATIONS)
from agent.agent4 import nodes
from agent.agent4.nodes import (AgentDeps, aggregate_verdict, route_after_validate, build_feedback,
                                recon_node, enumerate_node, validate_node, aggregate_node)
from agent.agent4.graph import run_pipeline

ACCT = "111122223333"
P = "drift-sandbox"
_checks: list[tuple[str, bool]] = []


def check(name, cond):
    _checks.append((name, bool(cond)))


def ra(short):
    return f"arn:aws:iam::{ACCT}:role/{P}-{short}"


# ---------------------------------------------------------------------------
# Synthetic PMapper account (so recon runs for real)
# ---------------------------------------------------------------------------
def pol(name, statements):
    return Policy(arn=f"arn:aws:iam::{ACCT}:policy/{name}", name=name,
                  policy_doc={"Version": "2012-10-17", "Statement": statements})


def role(name, admin=False, trust=None, policies=None):
    return Node(arn=ra(name), id_value=f"AROA-{name}", attached_policies=policies or [],
                group_memberships=[], trust_policy=trust or {"Version": "2012-10-17"},
                instance_profile=None, num_access_keys=0, active_password=False,
                is_admin=admin, permissions_boundary=None, has_mfa=False, tags=None)


# target trusts entry_role (so the Cell-2 guard finds a candidate actor); entry_role is the foothold.
_target_trust = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": {"AWS": ra("entry_role")}, "Action": "sts:AssumeRole"}]}
target = role("target", admin=True, trust=_target_trust)
entry = role("entry_role")
intended = role("intended")
PM_GRAPH = Graph(nodes=[target, entry, intended], edges=[], policies=[], groups=[],
                 metadata={"account_id": ACCT, "pmapper_version": "1.1.5"})


class FakeS3:
    def get_bucket_policy(self, Bucket): raise RuntimeError("no bucket in these scenarios")
    def get_public_access_block(self, Bucket): raise RuntimeError("no bucket")
    def get_bucket_acl(self, Bucket): raise RuntimeError("no bucket")
    def get_bucket_policy_status(self, Bucket): raise RuntimeError("no bucket")


class _FakeSts:
    def __init__(self, fake): self.fake = fake
    def assume_role(self, **kw):
        if self.fake.target_assumable:
            return {"Credentials": {"AccessKeyId": "A", "SecretAccessKey": "S", "SessionToken": "T"}}
        raise RuntimeError("AccessDenied")


class FakeAws:
    """Minimal bundle for the Cell-2 validator path (assume foothold -> assume target)."""
    def __init__(self, assumable=None, target_assumable=False):
        self.assumable = set(assumable or [])
        self.target_assumable = target_assumable
    def assume(self, role_arn, external_id=None, session_name="x"):
        return {"AccessKeyId": "A", "SecretAccessKey": "S", "SessionToken": "T"} \
            if role_arn in self.assumable else None
    def client(self, service, creds=None):
        return _FakeSts(self)
    def anonymous_client(self, service):
        return _FakeSts(self)


class RecLLM:
    """A recording fake model: returns scripted replies in order (last repeats), records every prompt."""
    def __init__(self, replies):
        self.replies = replies
        self.prompts: list[str] = []
        self.i = 0
    def __call__(self, prompt):
        self.prompts.append(prompt)
        r = self.replies[min(self.i, len(self.replies) - 1)]
        self.i += 1
        return r


def cell2_drift():
    return DriftEvent(run_id="c2", timestamp=datetime.now(timezone.utc),
                      changed_resources=[ChangedResource(arn=ra("target"), resource_type="iam_role",
                                                         change_type="modified",
                                                         added_principals=[ra("entry_role")])])


def novel_drift():
    # a drifted iam_policy matches no cell -> novel
    return DriftEvent(run_id="nov", timestamp=datetime.now(timezone.utc),
                      changed_resources=[ChangedResource(arn=f"arn:aws:iam::{ACCT}:policy/{P}-weird",
                                                        resource_type="iam_policy", change_type="modified")])


def deps(llm=None, assumable=None, target_assumable=False):
    return AgentDeps(pmapper_graph=PM_GRAPH, s3_client=FakeS3(),
                     aws=FakeAws(assumable=assumable or set(), target_assumable=target_assumable),
                     sandbox_prefix=P, llm=llm)


def init_state(drift):
    return PipelineState(run_id=drift.run_id, drift_event=drift)


# ===========================================================================
# A. aggregation precedence (exploitable > ambiguous > not_exploitable)
# ===========================================================================
check("[agg] any exploitable -> exploitable", aggregate_verdict(["not_exploitable", "exploitable", "ambiguous"]) == "exploitable")
check("[agg] ambiguous beats not_exploitable", aggregate_verdict(["not_exploitable", "ambiguous"]) == "ambiguous")
check("[agg] all not_exploitable -> not_exploitable", aggregate_verdict(["not_exploitable", "not_exploitable"]) == "not_exploitable")
check("[agg] empty -> not_exploitable", aggregate_verdict([]) == "not_exploitable")

# ===========================================================================
# B. route_after_validate — the capped-loop gate
# ===========================================================================
def _res(verdict):
    t = datetime(2026, 11, 11, tzinfo=timezone.utc)
    return ValidationResult(path_id="p", verdict=verdict, evidence="e", method="scripted",
                            started_at=t, completed_at=t, reverted=True)

def _st(verdicts, iteration):
    s = init_state(novel_drift())
    s.validation_results = [_res(v) for v in verdicts]
    s.iteration = iteration
    return s

check("[route] ambiguous + model + under cap -> refine",
      route_after_validate(_st(["ambiguous"], 0), deps(llm=RecLLM(["[]"]))) == "refine")
check("[route] ambiguous + model + AT cap -> aggregate",
      route_after_validate(_st(["ambiguous"], MAX_ITERATIONS), deps(llm=RecLLM(["[]"]))) == "aggregate")
check("[route] ambiguous + NO model -> aggregate (nothing to refine with)",
      route_after_validate(_st(["ambiguous"], 0), deps(llm=None)) == "aggregate")
check("[route] exploitable -> aggregate (never loops on a resolved verdict)",
      route_after_validate(_st(["exploitable"], 0), deps(llm=RecLLM(["[]"]))) == "aggregate")

# ===========================================================================
# C. build_feedback surfaces why the pass was unresolved
# ===========================================================================
s_fb = _st(["ambiguous"], 0)
s_fb.validation_results = [ValidationResult(path_id="nov-1", verdict="ambiguous",
                            evidence="no scripted validator matched", method="llm_fallback",
                            started_at=datetime(2026, 11, 11, tzinfo=timezone.utc),
                            completed_at=datetime(2026, 11, 11, tzinfo=timezone.utc), reverted=True)]
s_fb.final_verdict = {"provenance": {"rejected_cells": ["ex_s3_public"], "llm_error": None}}
fb = build_feedback(s_fb)
check("[feedback] names the unresolved path + guard-rejected cell",
      "nov-1" in fb and "ex_s3_public" in fb and "ambiguous" in fb)

# ===========================================================================
# D. node-level linear pass (recon -> enumerate -> validate -> aggregate), deterministic
# ===========================================================================
d = deps(assumable={ra("entry_role")}, target_assumable=True)
s = init_state(cell2_drift())
s = s.model_copy(update=recon_node(s, d))
check("[node] recon builds the roster graph + a recon timestamp",
      s.permission_graph is not None and any(t.stage == "recon" for t in s.timestamps))
check("[node] recon roster holds the sandbox principals", {n.node_id for n in s.permission_graph.nodes} >= {ra("target"), ra("entry_role")})
s = s.model_copy(update=enumerate_node(s, d))
check("[node] enumerate produced a pe_iam_trust candidate (deterministic)",
      len(s.candidate_paths) == 1 and s.candidate_paths[0].grid_cell == "pe_iam_trust")
s = s.model_copy(update=validate_node(s, d))
check("[node] validate produced one result", len(s.validation_results) == 1)
s = s.model_copy(update=aggregate_node(s, d))
check("[node] aggregate -> scenario exploitable", s.final_verdict["scenario_verdict"] == "exploitable")
check("[node] final_verdict records time-to-validated-proof as a float >= 0",
      isinstance(s.final_verdict["drift_to_proof_seconds"], float) and s.final_verdict["drift_to_proof_seconds"] >= 0)
check("[node] final_verdict lists per-stage timings", any(st["stage"] == "recon" for st in s.final_verdict["stages"]))

# ===========================================================================
# E. FULL GRAPH end-to-end via LangGraph
# ===========================================================================
# E1 — cell2 exploitable, deterministic (llm=None): linear, exploitable, 0 iterations
out = run_pipeline(init_state(cell2_drift()), deps(assumable={ra("entry_role")}, target_assumable=True))
check("[graph] cell2 exploitable -> scenario exploitable", out.final_verdict["scenario_verdict"] == "exploitable")
check("[graph] linear run did NOT loop (iterations == 0)", out.final_verdict["iterations"] == 0)
check("[graph] status complete + all four stages timestamped",
      out.status == "complete" and {"recon", "enumerate_i0", "validate_i0", "aggregate"} <= {t.stage for t in out.timestamps})
check("[graph] deterministic run records no LLM provenance", out.final_verdict.get("provenance") is None)

# E2 — cell2 exploitable, a guard-VALID LLM proposal: source=llm, agrees with deterministic
good = json.dumps([{"grid_cell": "pe_iam_trust", "target_arn": ra("target"),
                    "steps": [{"action": "sts:AssumeRole", "resource_arn": ra("target"),
                               "principal": ra("entry_role")}], "rationale": "entry added to trust"}])
out = run_pipeline(init_state(cell2_drift()),
                   deps(llm=RecLLM([good]), assumable={ra("entry_role")}, target_assumable=True))
check("[graph] LLM-driven cell2 -> exploitable", out.final_verdict["scenario_verdict"] == "exploitable")
check("[graph] provenance shows the LLM drove it + agreed with the deterministic baseline",
      out.final_verdict["provenance"]["source"] == "llm"
      and out.final_verdict["provenance"]["agrees_with_deterministic"] is True)

# E3 — a novel drift, deterministic (no model): ambiguous, and NO loop (nothing to refine with)
out = run_pipeline(init_state(novel_drift()), deps(llm=None))
check("[graph] novel drift (no model) -> scenario ambiguous", out.final_verdict["scenario_verdict"] == "ambiguous")
check("[graph] novel drift (no model) does NOT loop (iterations == 0)", out.final_verdict["iterations"] == 0)

# E4 — a novel drift, a JUNK LLM: loops to the cap, stays ambiguous, and the feedback reaches the prompt
junk = RecLLM(["this is not json, I cannot help"])
out = run_pipeline(init_state(novel_drift()), deps(llm=junk))
check("[graph] novel drift + junk model -> still ambiguous (safety net holds)",
      out.final_verdict["scenario_verdict"] == "ambiguous")
check("[graph] refine loop hit the cap exactly (iterations == MAX_ITERATIONS)",
      out.final_verdict["iterations"] == MAX_ITERATIONS)
check("[graph] the model was called once per enumerate pass (1 initial + MAX_ITERATIONS refines)",
      len(junk.prompts) == MAX_ITERATIONS + 1)
check("[graph] refine feedback reached a later prompt (the loop actually fed back)",
      any("PREVIOUS ATTEMPT FEEDBACK" in p for p in junk.prompts))
check("[graph] refine timestamps recorded for each loop pass",
      sum(1 for t in out.timestamps if t.stage.startswith("refine_i")) == MAX_ITERATIONS)

# ===========================================================================
# F. per-iteration provenance TRAIL (append-only; keeps the refine loop honest)
# ===========================================================================
# deterministic run: no LLM provenance trail at all
det_out = run_pipeline(init_state(cell2_drift()), deps(assumable={ra("entry_role")}, target_assumable=True))
check("[trail] deterministic run has no provenance_trail", not det_out.final_verdict.get("provenance_trail"))

# LLM linear run (1 pass): trail of length 1, carries the model's RAW proposal
llm_out = run_pipeline(init_state(cell2_drift()),
                       deps(llm=RecLLM([good]), assumable={ra("entry_role")}, target_assumable=True))
tr = llm_out.final_verdict.get("provenance_trail")
check("[trail] LLM linear run -> trail of exactly 1 pass", isinstance(tr, list) and len(tr) == 1)
check("[trail] pass 0 records source=llm + iteration 0", tr[0]["source"] == "llm" and tr[0]["iteration"] == 0)
check("[trail] pass 0 preserves the model's RAW proposal (grid_cell + target carried)",
      len(tr[0]["llm_proposed"]) == 1 and tr[0]["llm_proposed"][0]["grid_cell"] == "pe_iam_trust"
      and tr[0]["llm_proposed"][0]["target_arn"] == ra("target"))

# junk novel loop: one entry per pass, every pass fell back having parsed nothing usable
junk_out = run_pipeline(init_state(novel_drift()), deps(llm=RecLLM(["not json at all"])))
tr = junk_out.final_verdict.get("provenance_trail")
check("[trail] junk loop -> one trail entry per pass (MAX_ITERATIONS+1)", len(tr) == MAX_ITERATIONS + 1)
check("[trail] junk passes recorded as fallback with nothing parsed",
      all(e["used_fallback"] and e["proposed"] == 0 for e in tr))
check("[trail] trail iterations are 0..MAX_ITERATIONS in order",
      [e["iteration"] for e in tr] == list(range(MAX_ITERATIONS + 1)))

# explicit-novel loop: the model emits grid_cell 'novel' (guard-accepted), stays ambiguous, loops to the
# cap, and its RAW 'novel' proposal is preserved on EVERY pass — the honest record of the model's miss.
novel_json = json.dumps([{"grid_cell": "novel", "target_arn": f"arn:aws:iam::{ACCT}:policy/{P}-weird",
                          "steps": [], "rationale": "I think nothing applies"}])
nv_out = run_pipeline(init_state(novel_drift()), deps(llm=RecLLM([novel_json])))
check("[trail] explicit-novel loop still ends ambiguous", nv_out.final_verdict["scenario_verdict"] == "ambiguous")
tr = nv_out.final_verdict.get("provenance_trail")
check("[trail] explicit-novel: every pass recorded source=llm (guard accepted novel, no fallback)",
      len(tr) == MAX_ITERATIONS + 1 and all(e["source"] == "llm" and not e["used_fallback"] for e in tr))
check("[trail] explicit-novel: the model's RAW 'novel' proposal is preserved on each pass",
      all(e["llm_proposed"] and e["llm_proposed"][0]["grid_cell"] == "novel" for e in tr))

# ---------------------------------------------------------------------------
passed = sum(1 for _, ok in _checks if ok)
total = len(_checks)
print("=" * 72)
print("Agent 4 — orchestrator offline verification (nodes + compiled LangGraph)")
print("=" * 72)
for name, ok in _checks:
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
print("-" * 72)
print(f"  {passed}/{total} checks passed")
print("=" * 72)
_sys.exit(0 if passed == total else 1)
