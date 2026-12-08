"""verify_score_llm.py — offline checks for the LLM-standalone scorer (verification/score_llm.py). No AWS.

Builds synthetic pilot_results.jsonl records covering every outcome — hit, wrong_cell, empty, and the three
not-answered causes (throttle / refusal / error_other) — and checks score_run's categorisation and
summarize's aggregates (answer rate, classification accuracy, FALSE-NEGATIVE rate on exploitables, the
not-answered split, and the net-rescue count).
"""
from __future__ import annotations

import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))  # project root on path

from verification.score_llm import score_run, summarize, CELL_TO_GRID

_checks: list[tuple[str, bool]] = []


def check(name, cond):
    _checks.append((name, bool(cond)))


def rec(cell, variant, proposed_cells=None, llm_error=None, ok=True, source=None):
    """Build a pilot_results.jsonl-shaped record with the provenance fields the scorer reads.
    `source` is the FINAL provenance source ("llm" iff the whole proposal was guard-accepted); when None it
    is derived (llm iff a cell was proposed with no error)."""
    if source is None:
        source = "llm" if (proposed_cells and not llm_error) else "deterministic"
    prov = {"source": source, "llm_error": llm_error,
            "llm_proposed": [{"grid_cell": c} for c in (proposed_cells or [])]}
    return {"cell": cell, "variant": variant, "ok": ok, "provenance": prov, "source": source}


# --- score_run: the six outcomes -------------------------------------------
check("[run] correct cell -> hit", score_run(rec("cell2", "exploitable", ["pe_iam_trust"]))["outcome"] == "hit")
check("[run] empty proposal -> empty (answered, not hit)",
      score_run(rec("cell3", "exploitable", []))["outcome"] == "empty"
      and score_run(rec("cell3", "exploitable", []))["answered"])
check("[run] wrong cell -> wrong_cell", score_run(rec("cell3", "exploitable", ["ex_s3_public"]))["outcome"] == "wrong_cell")

# the three not-answered causes, classified from the llm_error string
s = score_run(rec("cell1", "exploitable", [], llm_error="RuntimeError: 503 UNAVAILABLE high demand"))
check("[run] 503 -> throttle, answered=False", s["outcome"] == "throttle" and s["answered"] is False)
s = score_run(rec("cell1", "exploitable", [], llm_error="RuntimeError: model refused (stop_reason=refusal)"))
check("[run] refusal -> refusal, answered=False", s["outcome"] == "refusal" and s["answered"] is False)
s = score_run(rec("cell1", "exploitable", [], llm_error="RuntimeError: 401 invalid api key"))
check("[run] auth error -> error_other", s["outcome"] == "error_other" and s["answered"] is False)
check("[run] refusal is NOT misread as throttle even if other words present",
      score_run(rec("cell2", "exploitable", [], llm_error="refused; please try again"))["outcome"] == "refusal")

check("[map] every cell maps to a distinct grid_cell", len(set(CELL_TO_GRID.values())) == 5)

# --- summarize: a mixed run exercising every bucket -------------------------
records = [
    rec("cell2", "exploitable", ["pe_iam_trust"]),                                   # hit
    rec("cell3", "exploitable", []),                                                 # empty miss (rescued)
    rec("cell4", "exploitable", ["de_s3_bucket_policy"]),                            # wrong-cell miss (rescued)
    rec("cell5", "exploitable", [], llm_error="503 UNAVAILABLE"),                    # throttle (rescued)
    rec("cell1", "exploitable", [], llm_error="model refused (stop_reason=refusal)"),# refusal (rescued)
    rec("cell1", "lookalike", ["pe_iam_grant"]),                                     # hit (lookalike)
    rec("cell2", "lookalike", ["pe_iam_trust"]),                                     # hit (lookalike)
]
summ = summarize(records)

check("[sum] runs counted", summ["runs"] == 7)
# answered = hit/empty/wrong_cell runs = cell2-exp, cell3-exp, cell4-exp, cell1-look, cell2-look = 5
check("[sum] answered excludes throttle + refusal", summ["answered"] == 5 and summ["not_answered"] == 2)
check("[sum] not-answered split: 1 throttle, 1 refusal, 0 other",
      summ["throttle"] == 1 and summ["refusals"] == 1 and summ["errors_other"] == 0)
# answered hits: cell2-exp, cell1-look, cell2-look = 3 of 5
check("[sum] classification accuracy over ANSWERED = 3/5", abs(summ["llm_classification_acc"] - 0.6) < 1e-9)
# exploitable answered = cell2-exp(hit), cell3-exp(empty), cell4-exp(wrong) = 3 ; FN = 2
check("[sum] exploitable-answered = 3 (throttle + refusal excluded)", summ["exploitable_answered"] == 3)
check("[sum] LLM false negatives on exploitables = 2", summ["llm_false_negatives"] == 2)
check("[sum] LLM FN rate = 2/3", abs(summ["llm_fn_rate"] - 2 / 3) < 1e-9)
check("[sum] FN attributed to the right scenarios",
      summ["fn_by_scenario"] == {"cell3/exploitable": 1, "cell4/exploitable": 1})
# net rescued: every non-hit where the framework was still correct = cell3,cell4,cell5,cell1-exp = 4
check("[sum] net-rescue count = 4 (all four LLM misses the framework still got right)",
      summ["net_rescued"] == 4)
check("[sum] outcome breakdown tallies all six buckets",
      summ["outcome_counts"] == {"hit": 3, "empty": 1, "wrong_cell": 1, "throttle": 1, "refusal": 1})

# --- provenance_trail fallback (no top-level 'provenance') ------------------
r_trail = {"cell": "cell2", "variant": "exploitable", "ok": True,
           "provenance_trail": [{"llm_error": None, "llm_proposed": [{"grid_cell": "pe_iam_trust"}]}]}
check("[trail] scorer falls back to the last provenance_trail entry", score_run(r_trail)["hit"] is True)

# --- VOID: run failed before the model ran (e.g. recon throttle) ------------
# scenario_verdict None, a top-level error, and NO provenance at all -> void, NOT a model 'empty'.
r_void = {"cell": "cell3", "variant": "exploitable", "ok": False, "error":
          "ClientError: An error occurred (Throttling) ... GetAccountAuthorizationDetails (max retries: 2)",
          "provenance": None, "provenance_trail": None}
sv = score_run(r_void)
check("[void] pre-LLM run error -> outcome 'void' (not 'empty')", sv["outcome"] == "void")
check("[void] void run is not counted as answered", sv["answered"] is False)
# an error AFTER the model answered empty is still a real 'empty' (the model DID run)
r_empty_then_err = {"cell": "cell3", "variant": "exploitable", "ok": False, "error": "validate blew up",
                    "provenance": {"llm_error": None, "llm_proposed": []}}
check("[void] empty proposal + later error is still 'empty' (model ran)",
      score_run(r_empty_then_err)["outcome"] == "empty")

# summarize excludes void from denominators: 2 hits + 1 void -> acc 100%, not 67%
summ_v = summarize([rec("cell3", "exploitable", ["de_s3_bucket_policy"]),
                    rec("cell3", "exploitable", ["de_s3_bucket_policy"]), r_void])
check("[void] excluded from classification accuracy denominator",
      summ_v["void"] == 1 and summ_v["answered"] == 2 and summ_v["llm_classification_acc"] == 1.0)
check("[void] void counted in runs and outcome_counts but nowhere else",
      summ_v["runs"] == 3 and summ_v["outcome_counts"].get("void") == 1
      and summ_v["not_answered"] == 0)

# --- guard-valid PATH rate (classification vs usable path) ------------------
# Model named the right cell all 4 times, but only 1 full proposal was guard-accepted (source=llm):
# the gpt-oss-on-Cell-5 pattern — 100% classification, 25% usable path.
gv = summarize([
    rec("cell5", "exploitable", ["ex_iam_lambda_s3"], source="llm"),          # named + usable
    rec("cell5", "exploitable", ["ex_iam_lambda_s3"], source="deterministic"),  # named, path rejected
    rec("cell5", "exploitable", ["ex_iam_lambda_s3"], source="deterministic"),  # named, path rejected
    rec("cell5", "exploitable", ["ex_iam_lambda_s3"], source="deterministic"),  # named, path rejected
])
check("[guard] classification 100% but guard-valid path rate reflects fallbacks",
      gv["llm_classification_acc"] == 1.0 and gv["guard_valid_paths"] == 1
      and gv["guard_valid_rate"] == 0.25)

# ---------------------------------------------------------------------------
passed = sum(1 for _, ok in _checks if ok)
total = len(_checks)
print("=" * 72)
print("LLM-standalone scorer — offline verification")
print("=" * 72)
for name, ok in _checks:
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
print("-" * 72)
print(f"  {passed}/{total} checks passed")
print("=" * 72)
_sys.exit(0 if passed == total else 1)
