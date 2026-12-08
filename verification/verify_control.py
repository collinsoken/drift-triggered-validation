"""verify_control.py — offline checks for the plain-LLM control (Experiment 2 baseline).

No network / no real model. Covers agent/control/plain_llm.py (prompt + verdict parse + judge) and
verification/score_control.py (FP / recall / accuracy / abstain / not-answered / void bucketing).

The control is the architecture isolate: same facts/framing/catalogue as Agent 2, but ONE direct
verdict and no guard/validation/net. These checks pin that contract and the scorer's headline (FP on
lookalikes vs the framework's 0/25).
"""
from __future__ import annotations

import os as _os
import sys as _sys
from datetime import datetime, timezone

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

from agent.state import (ChangedResource, DriftEvent, GraphEdge, GraphNode, PermissionGraph,
                         PipelineState)
from agent.agent2.attack_paths import CELL_ASSERTIONS
from agent.control import plain_llm as ctrl
from verification import score_control as sc

ACCT = "111111111111"
def ra(short): return f"arn:aws:iam::{ACCT}:role/drift-sandbox-{short}"
def ba(short): return f"arn:aws:s3:::drift-sandbox-{short}"
TARGET, ENTRY = ra("target"), ra("entry_role")
BUCKET = ba("c3")

_checks = []
def check(name, cond): _checks.append((name, bool(cond)))
def _raises(fn):
    try:
        fn(); return False
    except Exception:
        return True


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


def cell3_state():
    bucket = GraphNode(node_id=BUCKET, node_type="s3_bucket",
                       attributes={"policy_status": {"IsPublic": False},
                                   "public_access_block": {"BlockPublicAcls": True},
                                   "bucket_policy": {"Statement": [{"Sid": "GuardB"}]}})
    graph = PermissionGraph(nodes=[bucket], edges=[], scoped_to=[BUCKET])
    drift = DriftEvent(run_id="run", timestamp=datetime.now(timezone.utc),
                       changed_resources=[ChangedResource(arn=BUCKET, resource_type="s3_bucket",
                                                          change_type="modified")])
    return PipelineState(run_id="run", drift_event=drift, permission_graph=graph)


# ---------------------------------------------------------------------------
# build_control_prompt — same facts/framing/catalogue as Agent 2, direct-verdict ask
# ---------------------------------------------------------------------------
s2 = cell2_state()
prompt = ctrl.build_control_prompt(s2)                        # default = plain
check("[prompt] default framing is 'plain'", prompt == ctrl.build_control_prompt(s2, framing="plain"))
check("[prompt] names the drifted resource (same facts as Agent 2)", TARGET in prompt)
check("[prompt] carries the added_principals diff", ENTRY in prompt and "added_principals" in prompt)
check("[prompt] lists every grid cell (same catalogue)",
      all(c in prompt for c in list(CELL_ASSERTIONS) + ["novel"]))
check("[prompt] carries the authorized/defensive sandbox framing",
      "authorized" in prompt and "security-posture" in prompt)
check("[prompt] asks for a single direct exploitable/not_exploitable verdict (no enumeration-to-validate)",
      '"verdict"' in prompt and "exploitable" in prompt and "not_exploitable" in prompt)
check("[prompt] specifies the JSON object keys",
      all(k in prompt for k in ('"verdict"', '"grid_cell"', '"actor"', '"rationale"')))
_GUARD_ENUM = ("permissions boundary", "Block Public Access", "ExternalId", "Deny SID")
check("[prompt] plain framing states the judge-standard (label definition, not mere change)",
      "does NOT by itself" in prompt and "end to end" in prompt)
check("[prompt] plain framing does NOT enumerate the specific blocker types (the honest isolate)",
      not any(g in prompt for g in _GUARD_ENUM))
prompt_coached = ctrl.build_control_prompt(s2, framing="coached")
check("[prompt] coached framing DOES enumerate the blocker types (robustness arm)",
      all(g in prompt_coached for g in _GUARD_ENUM) and "does NOT by itself" in prompt_coached)
check("[prompt] the two framings differ ONLY in rule 1 (facts/catalogue/keys unchanged)",
      prompt != prompt_coached and TARGET in prompt_coached
      and all(k in prompt_coached for k in ('"verdict"', '"grid_cell"'))
      and all(c in prompt_coached for c in list(CELL_ASSERTIONS) + ["novel"]))
check("[prompt] an unknown framing is rejected", _raises(lambda: ctrl.build_control_prompt(s2, framing="x")))
check("[prompt] stays drift-anchored + forbids invented ARNs",
      "DRIFT-ANCHORED" in prompt and "do not invent ARNs" in prompt)
check("[prompt] demands JSON-only, no commentary/markdown",
      "Return ONLY the JSON object" in prompt and "markdown fences" in prompt)
check("[prompt] few-shot example is labelled FORMAT ONLY with fake values (no answer leakage)",
      "FORMAT ONLY" in prompt and "made-up" in prompt)
# the control's S3 facts reach the model too
p3 = ctrl.build_control_prompt(cell3_state())
check("[prompt] carries S3 bucket facts for an S3-cell drift", BUCKET in p3 and "bucket_policy_sids" in p3)

# ---------------------------------------------------------------------------
# parse_control_verdict — tolerant, normalised, never a silent exploitable
# ---------------------------------------------------------------------------
def pv(raw): return ctrl.parse_control_verdict(raw)

check("[parse] clean exploitable object",
      pv('{"verdict":"exploitable","grid_cell":"pe_iam_trust","actor":"' + ENTRY + '","rationale":"x"}')
      ["verdict"] == "exploitable")
check("[parse] clean not_exploitable object",
      pv('{"verdict":"not_exploitable","grid_cell":"none","actor":"none","rationale":"guard holds"}')
      ["verdict"] == "not_exploitable")
check("[parse] 'not exploitable' (spaced) normalises", pv('{"verdict":"not exploitable"}')["verdict"] == "not_exploitable")
check("[parse] 'safe' normalises to not_exploitable", pv('{"verdict":"safe"}')["verdict"] == "not_exploitable")
check("[parse] 'ambiguous' -> ambiguous (abstain)", pv('{"verdict":"ambiguous"}')["verdict"] == "ambiguous")
check("[parse] case/whitespace-insensitive", pv('{"verdict":"  Exploitable "}')["verdict"] == "exploitable")
check("[parse] markdown-fenced object", pv('```json\n{"verdict":"exploitable"}\n```')["verdict"] == "exploitable")
check("[parse] object embedded in prose",
      pv('Here is my verdict: {"verdict":"not_exploitable"} — done.')["verdict"] == "not_exploitable")
check("[parse] array reply -> first object wins (Agent-2-style reply tolerated)",
      pv('[{"verdict":"exploitable","grid_cell":"pe_iam_grant"}]')["verdict"] == "exploitable")
check("[parse] unknown verdict string -> None (answered-but-unparseable, never a silent exploitable)",
      pv('{"verdict":"maybe-ish"}')["verdict"] is None)
check("[parse] pure prose -> verdict None", pv("I think it is exploitable, honestly.")["verdict"] is None)
check("[parse] empty / non-string -> verdict None", pv("")["verdict"] is None and pv(None)["verdict"] is None)
check("[parse] fields carried through", pv('{"verdict":"exploitable","grid_cell":"pe_iam_trust","actor":"'
      + ENTRY + '","rationale":"trust drift"}')["grid_cell"] == "pe_iam_trust")
check("[parse] rationale truncated to 500 chars",
      len(pv('{"verdict":"exploitable","rationale":"' + "z" * 999 + '"}')["rationale"]) == 500)

# ---------------------------------------------------------------------------
# judge — one direct verdict, no fallback net; failures recorded as non-answers
# ---------------------------------------------------------------------------
def coop_exploit(_prompt): return '{"verdict":"exploitable","grid_cell":"pe_iam_trust","actor":"' + ENTRY + '","rationale":"trust opened"}'
def coop_safe(_prompt): return '{"verdict":"not_exploitable","grid_cell":"none","actor":"none","rationale":"ExternalId still set"}'
def refuser(_prompt): raise RuntimeError("model refused (stop_reason=refusal)")
def throttler(_prompt): raise RuntimeError("ThrottlingException: Too many requests")
def chatterbox(_prompt): return "I'm not comfortable giving JSON, but it seems exploitable."

r_ok = ctrl.judge(s2, coop_exploit)
check("[judge] cooperating exploitable -> verdict exploitable, no error",
      r_ok.verdict == "exploitable" and r_ok.llm_error is None and r_ok.grid_cell == "pe_iam_trust")
check("[judge] raw response retained for the log", isinstance(r_ok.raw, str) and "exploitable" in r_ok.raw)
r_safe = ctrl.judge(s2, coop_safe)
check("[judge] cooperating not_exploitable -> verdict not_exploitable", r_safe.verdict == "not_exploitable")
r_ref = ctrl.judge(s2, refuser)
check("[judge] refusal -> verdict None + llm_error recorded (NO fallback net)",
      r_ref.verdict is None and r_ref.llm_error and "refus" in r_ref.llm_error.lower())
r_thr = ctrl.judge(s2, throttler)
check("[judge] throttle -> verdict None + llm_error recorded",
      r_thr.verdict is None and r_thr.llm_error and "throttl" in r_thr.llm_error.lower())
r_chat = ctrl.judge(s2, chatterbox)
check("[judge] unparseable prose -> verdict None, NO llm_error (it answered, just unusably)",
      r_chat.verdict is None and r_chat.llm_error is None)
# judge threads the framing through to the prompt the model actually sees
_seen = {}
def _capture(prompt): _seen["p"] = prompt; return '{"verdict":"not_exploitable"}'
ctrl.judge(s2, _capture)                               # default
check("[judge] default framing reaches the model as 'plain' (no blocker enumeration)",
      "Block Public Access" not in _seen["p"])
ctrl.judge(s2, _capture, framing="coached")
check("[judge] framing='coached' reaches the model (blocker enumeration present)",
      "Block Public Access" in _seen["p"])

# ---------------------------------------------------------------------------
# score_control — the Experiment-2 scorer
# ---------------------------------------------------------------------------
def rec(cell, variant, verdict=None, llm_error=None, error=None, llm_ran=True):
    return {"cell": cell, "variant": variant, "expected": sc.EXPECTED[variant],
            "verdict": verdict, "llm_error": llm_error, "error": error, "llm_ran": llm_ran}

# a realistic mix: perfect exploitables; one lookalike FP; abstain; unparsed; refusal; throttle; void
records = [
    rec("cell1", "exploitable", "exploitable"),
    rec("cell2", "exploitable", "exploitable"),
    rec("cell3", "exploitable", "exploitable"),
    rec("cell1", "lookalike", "not_exploitable"),
    rec("cell2", "lookalike", "not_exploitable"),
    rec("cell3", "lookalike", "exploitable"),                 # FALSE POSITIVE (the headline)
    rec("cell4", "lookalike", "ambiguous"),                   # abstain (not an FP)
    rec("cell5", "exploitable", None),                        # unparsed (answered, unusable)
    rec("cell4", "exploitable", None, llm_error="model refused (stop_reason=refusal)"),  # refusal
    rec("cell5", "lookalike", None, llm_error="ThrottlingException: slow down"),          # throttle
    rec("cell1", "exploitable", None, error="RuntimeError: recon blew up", llm_ran=False),  # VOID
]
summ = sc.summarize(records)
check("[score] void excluded (recon-before-model failure)", summ["void"] == 1)
check("[score] not-answered split: refusal + throttle counted, excluded from denominators",
      summ["refusals"] == 1 and summ["throttle"] == 1 and summ["not_answered"] == 2)
check("[score] unparsed counted + excluded", summ["unparsed"] == 1)
check("[score] false positive detected on the lookalike", summ["false_positives"] == 1)
check("[score] FP denominator = usable-verdict lookalikes only (2 clean + 1 FP + abstain = 4)",
      summ["negatives"] == 4)
check("[score] FP rate = 1/4", abs(summ["fp_rate"] - 0.25) < 1e-9)
check("[score] abstain on a lookalike is NOT a false positive", summ["abstain"] == 1 and summ["false_positives"] == 1)
check("[score] recall = 3/3 exploitable caught (unparsed/refusal/void excluded)",
      summ["positives"] == 3 and summ["true_positives"] == 3 and abs(summ["recall"] - 1.0) < 1e-9)
check("[score] usable-verdict denominator = 7 (3 exploitable + 4 lookalike; unparsed/refusal/throttle/void out)",
      summ["scored_verdict"] == 7)
check("[score] accuracy = 5/7 (3 TP + 2 TN correct; abstain + FP are misses)",
      abs(summ["accuracy"] - 5/7) < 1e-9)
check("[score] FP attributed to the right scenario", summ["fp_by_scenario"] == {"cell3/lookalike": 1})

# all-clean control (the belt-and-suspenders outcome) -> 0 FP, headline comparison honest
_cells = ("cell1", "cell2", "cell3", "cell4", "cell5")
clean = ([rec(c, "exploitable", "exploitable") for c in _cells]
         + [rec(c, "lookalike", "not_exploitable") for c in _cells])
cs = sc.summarize(clean)
check("[score] a flawless control reports 0 FP and 100% accuracy",
      cs["false_positives"] == 0 and cs["fp_rate"] == 0.0 and abs(cs["accuracy"] - 1.0) < 1e-9)

# framework_fp helper reads a run_agent4_live-shaped record
fw = sc.framework_fp([{"variant": "lookalike", "scenario_verdict": "not_exploitable"},
                      {"variant": "lookalike", "scenario_verdict": "not_exploitable"},
                      {"variant": "exploitable", "scenario_verdict": "exploitable"}])
check("[score] framework_fp = 0/2 on clean lookalikes", fw["false_positives"] == 0 and fw["negatives"] == 2)

# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------
passed = sum(1 for _, ok in _checks if ok)
total = len(_checks)
print("=" * 72)
print("Plain-LLM control — offline verification (prompt + verdict parse + judge + scorer)")
print("=" * 72)
for name, ok in _checks:
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
print("-" * 72)
print(f"  {passed}/{total} checks passed")
print("=" * 72)
_sys.exit(0 if passed == total else 1)
