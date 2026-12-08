"""verify_agent2_llm_proposer.py — offline checks for Agent 2's LLM proposer, model-agnostic.

No network / no real model. Covers both halves of agent/agent2/llm_proposer.py:
  - prompt + parse: build_prompt carries the right facts + schema; parse_paths turns a canned reply into
    typed CandidatePaths, with the assertion filled by US (not the model) and bad input degrading safely.
  - orchestration: propose_paths runs Option B (guard-filter -> deterministic fallback), records
    provenance (ProposalResult), and keeps the LLM's raw proposals for measurement even on fallback.
"""
from __future__ import annotations

import json
import os as _os
import sys as _sys
from datetime import datetime, timezone

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

from agent.state import (ChangedResource, DriftEvent, GraphEdge, GraphNode, PermissionGraph,
                         PipelineState)
from agent.agent2.attack_paths import CELL_ASSERTIONS
from agent.agent2 import llm_proposer as lp

ACCT = "111111111111"
def ra(short): return f"arn:aws:iam::{ACCT}:role/drift-sandbox-{short}"
TARGET, ENTRY, INTENDED = ra("target"), ra("entry_role"), ra("intended")

_checks = []
def check(name, cond): _checks.append((name, bool(cond)))


def cell2_state():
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
    drift = DriftEvent(run_id="run", timestamp=datetime.now(timezone.utc),
                       changed_resources=[ChangedResource(arn=TARGET, resource_type="iam_role",
                                                          change_type="modified",
                                                          added_principals=[ENTRY])])
    return PipelineState(run_id="run", drift_event=drift, permission_graph=graph)


s = cell2_state()

# --- build_prompt carries the evidence + the contract ----------------------
prompt = lp.build_prompt(s)
check("[prompt] names the drifted resource", TARGET in prompt)
check("[prompt] carries the added_principals diff", ENTRY in prompt and "added_principals" in prompt)
check("[prompt] lists every grid cell", all(c in prompt for c in list(CELL_ASSERTIONS) + ["novel"]))
check("[prompt] states the drift-anchored + discover-the-actor rules",
      "DRIFT-ANCHORED" in prompt and "DISCOVER" in prompt)
check("[prompt] specifies the JSON output keys",
      all(k in prompt for k in ("grid_cell", "target_arn", "steps", "rationale")))
# --- defensive framing + firm JSON-only (the refusal/chattiness hardening) -------
check("[prompt] carries the authorized/defensive sandbox framing (refusal hardening)",
      "authorized" in prompt and "security-posture" in prompt and "never execute" in prompt)
check("[prompt] firmly forbids commentary and demands JSON-only (Gemma chattiness hardening)",
      "Do not add any explanation" in prompt and "empty array" in prompt)
check("[prompt] carries a format-only few-shot example with fake ARNs (weak-model hardening)",
      "EXAMPLE" in prompt and "example-role" in prompt and "000000000000" in prompt
      and "FORMAT only" in prompt)  # labelled format-only, not presented as a real answer
check("[prompt] the few-shot example is a DIFFERENT cell from the drifted scenario (reduces copying)",
      '"grid_cell": "pe_iam_grant"' in prompt)  # scenario under test is pe_iam_trust
check("[system] SYSTEM_PROMPT is a non-empty defensive framing naming JSON-only",
      isinstance(lp.SYSTEM_PROMPT, str) and "authorized" in lp.SYSTEM_PROMPT
      and "JSON" in lp.SYSTEM_PROMPT)
# --- refine-loop feedback hook: build_prompt surfaces validation_feedback into the prompt ------
check("[prompt] no feedback block on the first pass (validation_feedback empty)",
      "PREVIOUS ATTEMPT FEEDBACK" not in prompt)
s_fb = cell2_state(); s_fb.validation_feedback = "prior attempt was ambiguous: novel path, nothing matched"
prompt_fb = lp.build_prompt(s_fb)
check("[prompt] feedback block appears when Agent 4 set validation_feedback",
      "PREVIOUS ATTEMPT FEEDBACK" in prompt_fb and "nothing matched" in prompt_fb)
check("[prompt] feedback prompt still carries the facts + schema (additive, not a replacement)",
      TARGET in prompt_fb and all(k in prompt_fb for k in ("grid_cell", "target_arn", "steps")))

# --- graph_facts shape ------------------------------------------------------
facts = lp.graph_facts(s)
check("[facts] changed_resources carries added_principals",
      facts["changed_resources"][0]["added_principals"] == [ENTRY])
check("[facts] iam principal marked drifted + trusts entry",
      any(p["drifted"] and ENTRY in p["trusts"] for p in facts["iam_principals"]))

# --- parse: a well-formed reply --------------------------------------------
good = json.dumps([{"grid_cell": "pe_iam_trust", "target_arn": TARGET,
                    "steps": [{"action": "sts:AssumeRole", "resource_arn": TARGET, "principal": ENTRY}],
                    "rationale": "entry_role was added to target's trust"}])
p = lp.parse_paths(good, s)
check("[parse] one path from one item", len(p) == 1)
check("[parse] grid_cell carried from the model", p[0].grid_cell == "pe_iam_trust")
check("[parse] target + step carried", p[0].assertion_spec.target_arn == TARGET
      and p[0].steps[0].principal == ENTRY)
check("[parse] WE author the assertion from the pinned table (not the model)",
      p[0].assertion_spec.check == CELL_ASSERTIONS["pe_iam_trust"][0])

# --- parse: the model must NOT be able to redirect the assertion -----------
malicious = json.dumps([{"grid_cell": "pe_iam_trust", "target_arn": TARGET, "steps": [],
                         "check": "anonymous_get_object_succeeds",  # model tries to pick the check
                         "assertion_spec": {"check": "evil"}, "rationale": "x"}])
pm = lp.parse_paths(malicious, s)
check("[parse] model-supplied check/assertion_spec is ignored",
      pm and pm[0].assertion_spec.check == CELL_ASSERTIONS["pe_iam_trust"][0])

# --- parse: tolerate a ```json fence ---------------------------------------
fenced = "```json\n" + good + "\n```"
check("[parse] tolerates a markdown code fence", len(lp.parse_paths(fenced, s)) == 1)

# --- parse: novel item ------------------------------------------------------
pv = lp.parse_paths(json.dumps([{"grid_cell": "novel", "target_arn": TARGET, "steps": [],
                                 "rationale": "unmatched"}]), s)
check("[parse] novel item -> novel path with llm_fallback assertion",
      pv and pv[0].grid_cell == "novel" and pv[0].assertion_spec.check == "llm_fallback_required")

# --- parse: robustness ------------------------------------------------------
check("[parse] malformed (non-JSON) reply -> [] (no raise)", lp.parse_paths("sorry, I cannot help", s) == [])
check("[parse] unknown grid_cell is skipped",
      lp.parse_paths(json.dumps([{"grid_cell": "pe_iam_delete", "target_arn": TARGET}]), s) == [])
check("[parse] empty array -> []", lp.parse_paths("[]", s) == [])
partial = json.dumps([{"grid_cell": "pe_iam_grant", "target_arn": ra("c1-entry_role"),
                       "steps": [{"action": "iam:PutRolePolicy"}]}])  # step missing fields
pp = lp.parse_paths(partial, s)
check("[parse] path kept but malformed step dropped", pp and len(pp[0].steps) == 0)

# ===========================================================================
# Option-B orchestration (propose -> guard-filter -> fallback -> record)
# ===========================================================================
from agent.agent2.attack_paths import deterministic_paths, enumerate_paths  # noqa: E402

def fixed_llm(text):           # a model that always returns `text`
    return lambda _prompt: text
def boom_llm(_prompt):         # a model/transport that errors
    raise RuntimeError("model timeout")

det = deterministic_paths(s)   # the deterministic baseline for this cell-2 state

# 1. a correct, guard-consistent proposal -> source=llm, agrees with the deterministic baseline
r_ok = lp.propose_paths(s, fixed_llm(good))
check("[2b] good proposal -> source=llm, not fallback", r_ok.source == "llm" and not r_ok.used_fallback)
check("[2b] good proposal accepted past the guard", r_ok.accepted == 1 and len(r_ok.paths) == 1)
check("[2b] good proposal agrees with the deterministic classifier", r_ok.agrees_with_deterministic)

# 2. a guard-VIOLATING proposal (ex_s3_public on an IAM role) -> rejected -> deterministic fallback
bad_cell = json.dumps([{"grid_cell": "ex_s3_public", "target_arn": TARGET, "steps": [],
                        "rationale": "wrong — target is a role, not a public bucket"}])
r_bad = lp.propose_paths(s, fixed_llm(bad_cell))
check("[2b] guard rejects the inconsistent cell", "ex_s3_public" in r_bad.rejected_cells)
check("[2b] rejection -> deterministic fallback (never an unguarded path)",
      r_bad.source == "deterministic" and r_bad.used_fallback
      and {p.grid_cell for p in r_bad.paths} == {p.grid_cell for p in det})
check("[2b] the LLM's RAW proposal is retained for measurement even on fallback",
      [p.grid_cell for p in r_bad.llm_proposed] == ["ex_s3_public"])

# 3. a model that errors -> degrade to deterministic, error recorded
r_err = lp.propose_paths(s, boom_llm)
check("[2b] model error -> fallback + llm_error recorded",
      r_err.used_fallback and r_err.llm_error and "model timeout" in r_err.llm_error
      and {p.grid_cell for p in r_err.paths} == {p.grid_cell for p in det})

# 4. a malformed reply -> fallback, nothing parsed
r_junk = lp.propose_paths(s, fixed_llm("I won't answer"))
check("[2b] malformed reply -> fallback, proposed=0", r_junk.used_fallback and r_junk.proposed == 0)

# 5. enumerate_paths wiring: no llm == deterministic; with llm == Option B
check("[2b] enumerate_paths(state) unchanged when no llm given",
      {p.grid_cell for p in enumerate_paths(s)} == {p.grid_cell for p in det})
check("[2b] enumerate_paths(state, llm) routes through Option B",
      [p.path_id for p in enumerate_paths(s, fixed_llm(good))] == [p.path_id for p in r_ok.paths])

# --- scripted-step graft: Cell-5 probe/exec facts come from US, not the LLM ----
from agent.state import CandidatePath as _CP, PathStep as _PS, AssertionSpec as _AS  # noqa: E402

C5T = ra("c5-sensitive")
_base5 = _CP(path_id="run-c5-det", grid_cell="ex_iam_lambda_s3",
             steps=[_PS(action="iam:PassRole", resource_arn=ra("c5-exec"), principal=ra("c5-entry_role")),
                    _PS(action="lambda:CreateFunction", resource_arn="drift-sandbox-c5-probe",
                        principal=ra("c5-entry_role")),
                    _PS(action="lambda:InvokeFunction", resource_arn="drift-sandbox-c5-probe",
                        principal=ra("c5-entry_role"))],
             assertion_spec=_AS(check="lambda_chain_reaches_object", target_arn=C5T, expected_signal="read=True"),
             rationale="det", rank=1)
_llm5 = _CP(path_id="run-c5-llm1", grid_cell="ex_iam_lambda_s3",
            steps=[_PS(action="s3:GetObject", resource_arn=C5T, principal=ra("c5-entry_role"))],  # thin LLM steps
            assertion_spec=_AS(check="lambda_chain_reaches_object", target_arn=C5T, expected_signal="read=True"),
            rationale="llm", rank=1)
_grafted = lp._with_scripted_steps([_llm5], [_base5])
check("[graft] cell5 accepted path gets the deterministic exec/probe steps",
      [(st.action, st.resource_arn) for st in _grafted[0].steps]
      == [(st.action, st.resource_arn) for st in _base5.steps])
check("[graft] the coupled probe name (not a dynamic one) is now on the path",
      any(st.action == "lambda:CreateFunction" and st.resource_arn == "drift-sandbox-c5-probe"
          for st in _grafted[0].steps))
check("[graft] the RAW llm proposal is NOT mutated (measurement integrity)",
      [st.action for st in _llm5.steps] == ["s3:GetObject"])
_llm2 = _CP(path_id="x", grid_cell="pe_iam_trust",
            steps=[_PS(action="sts:AssumeRole", resource_arn=TARGET, principal=ENTRY)],
            assertion_spec=_AS(check=CELL_ASSERTIONS["pe_iam_trust"][0], target_arn=TARGET, expected_signal="x"),
            rationale="", rank=1)
check("[graft] a non-cell5 path is passed through untouched",
      lp._with_scripted_steps([_llm2], [_base5])[0] is _llm2)

# ===========================================================================
# llm_client — the reproducibility-logging wrapper
# ===========================================================================
from agent.agent2.llm_client import LoggingLLM  # noqa: E402

rec_llm = LoggingLLM(fixed_llm(good), model="pinned-frontier-snapshot")
r_log = lp.propose_paths(s, rec_llm)
check("[client] LoggingLLM is a drop-in llm the proposer uses normally",
      r_log.source == "llm" and r_log.accepted == 1)
check("[client] LoggingLLM records the pinned model id + prompt + response for reproducibility",
      len(rec_llm.calls) == 1 and rec_llm.calls[0]["model"] == "pinned-frontier-snapshot"
      and "FACTS" in rec_llm.calls[0]["prompt"] and rec_llm.calls[0]["response"] == good)

def _boom(_p): raise RuntimeError("provider 500")
rec_err = LoggingLLM(_boom, model="pinned-frontier-snapshot")
r_logerr = lp.propose_paths(s, rec_err)
check("[client] a logged provider error is recorded AND degrades to deterministic fallback",
      r_logerr.used_fallback and rec_err.calls and "provider 500" in rec_err.calls[0].get("error", ""))

# --- real adapter factories build OFFLINE (no SDK import, no network, model never called) ----
from agent.agent2.llm_client import (make_openweights_llm, make_frontier_llm,  # noqa: E402
                                     make_openai_compatible_llm, OPENWEIGHTS_PILOT_MODEL,
                                     OPENWEIGHTS_RUN_MODEL, FRONTIER_MODEL)
ow = make_openweights_llm()
check("[client] make_openweights_llm defaults to the free pilot model id (gemma)",
      isinstance(ow, LoggingLLM) and ow.model == OPENWEIGHTS_PILOT_MODEL == "gemma-4-31b-it")
check("[client] building a factory does NOT import an SDK or call the model",
      ow.calls == [])
check("[client] hosted + frontier arms also build offline with their pinned ids",
      make_openai_compatible_llm(base_url="http://x", api_key_env="NOPE").model == OPENWEIGHTS_RUN_MODEL
      and make_frontier_llm().model == FRONTIER_MODEL)

# --- transient-error retry helper (the 503 "high demand" fix) --------------------------------
from agent.agent2.llm_client import _with_retry, _is_transient  # noqa: E402

check("[retry] a 503/overload is classified transient, a refusal is not",
      _is_transient(RuntimeError("503 UNAVAILABLE high demand")) and _is_transient(RuntimeError("500 INTERNAL"))
      and not _is_transient(RuntimeError("model refused (stop_reason=refusal)")))

_calls = {"n": 0}
def _flaky():
    _calls["n"] += 1
    if _calls["n"] < 3:
        raise RuntimeError("503 UNAVAILABLE")   # transient twice, then succeed
    return "ok"
check("[retry] retries transient errors then succeeds (base_delay=0, no sleep)",
      _with_retry(_flaky, attempts=5, base_delay=0) == "ok" and _calls["n"] == 3)

_hits = {"n": 0}
def _always_transient():
    _hits["n"] += 1
    raise RuntimeError("503 UNAVAILABLE")
try:
    _with_retry(_always_transient, attempts=3, base_delay=0)
    _exhausted = False
except RuntimeError:
    _exhausted = True
check("[retry] gives up after `attempts` transient failures (then raises for the proposer to catch)",
      _exhausted and _hits["n"] == 3)

_once = {"n": 0}
def _auth_error():
    _once["n"] += 1
    raise RuntimeError("401 invalid api key")   # non-transient: must NOT retry
try:
    _with_retry(_auth_error, attempts=5, base_delay=0)
except RuntimeError:
    pass
check("[retry] a non-transient error is raised immediately (no wasted retries)", _once["n"] == 1)

# --- report -----------------------------------------------------------------
passed = sum(1 for _, ok in _checks if ok)
total = len(_checks)
print("=" * 72)
print("Agent 2 — LLM proposer offline verification (prompt + parse + orchestration, model-agnostic)")
print("=" * 72)
for name, ok in _checks:
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
print("-" * 72)
print(f"  {passed}/{total} checks passed")
print("=" * 72)
_sys.exit(0 if passed == total else 1)
