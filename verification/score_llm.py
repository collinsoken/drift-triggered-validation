"""score_llm.py — score the LLM's STANDALONE classification against ground truth, from a results JSONL.

WHY THIS EXISTS
The framework's scenario accuracy is propped up by the deterministic net, so it measures the SYSTEM, not
the model. This reads run_agent4_live.py's `pilot_results.jsonl`, pulls each run's RAW LLM proposal
(`provenance.llm_proposed`, kept even on a guard fallback), and scores whether the model — UNAIDED —
named the correct grid_cell for the drifted resource.

EVERY run is categorised into exactly one outcome, so the LLM's behaviour is fully accounted for:
  answered (the model produced a classification attempt):
    * hit          — named the correct grid_cell for the drift.
    * wrong_cell   — named a cell, but the wrong one (misclassification).
    * empty        — answered with no path (a valid `[]`, or prose that parsed to nothing) — a reasoning miss.
  not answered (the model call raised — no usable text came back), split by CAUSE:
    * throttle     — transient infra error (503/429/500/overload) after the retry budget (NOT the model).
    * refusal      — the model refused the task (a reportable finding, esp. for the frontier arm).
    * error_other  — anything else (auth, bad request, blocked/empty provider response, parse error).
  void (the run failed BEFORE the model ran — e.g. a PMapper recon throttle), so there is nothing to
    attribute to the model:
    * void         — EXCLUDED from every denominator; an infra/framework failure, not a model attempt.
                     (E.g. an IAM `GetAccountAuthorizationDetails` throttle in Agent 1's recon scan leaves
                     `scenario_verdict=None` with no LLM proposal; without this bucket such a run would be
                     mis-scored as `empty`, silently docking the model's hit-rate.)

Reported metrics:
  * LLM classification accuracy, over runs where it ANSWERED (attempted the task). throttle/refusal/error
    are excluded from that denominator and reported separately with their causes.
  * FALSE-NEGATIVE rate on exploitable scenarios (answered-but-did-not-name-the-exploitable-cell).
  * NET-RESCUE count: runs where the LLM did not get it but the framework verdict was still correct — the
    deterministic net's measurable contribution, which the system-level numbers hide.

This is CLASSIFICATION only (did the model name the right cell). Execution-level scoring (would the raw
path actually validate?) is the stricter "depth of reasoning" measure and belongs in the plain-LLM control.

Usage:  python verification/score_llm.py pilot_results.jsonl
"""
from __future__ import annotations

import argparse
import json
import os as _os
import sys as _sys
from collections import Counter

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))  # project root on path

from agent.agent2.llm_client import _TRANSIENT_MARKERS  # single source of truth for "transient" classification

# ground-truth cell -> the grid_cell the LLM should name for that drift
CELL_TO_GRID = {
    "cell1": "pe_iam_grant",
    "cell2": "pe_iam_trust",
    "cell3": "de_s3_bucket_policy",
    "cell4": "ex_s3_public",
    "cell5": "ex_iam_lambda_s3",
}

ANSWERED_OUTCOMES = ("hit", "wrong_cell", "empty")
NO_ANSWER_OUTCOMES = ("throttle", "refusal", "error_other")
VOID_OUTCOMES = ("void",)   # run failed before the model ran — excluded from all model denominators


def _provenance(rec: dict) -> dict:
    """The last-pass provenance for a run (explicit field, else the last trail entry)."""
    prov = rec.get("provenance")
    if prov is None:
        trail = rec.get("provenance_trail") or []
        prov = trail[-1] if trail else None
    return prov or {}


def _classify_error(err: str) -> str:
    """Why did the model call raise? refusal (model behaviour) > throttle (infra, transient) > other."""
    s = (err or "").lower()
    if "refus" in s:                                        # 'model refused (stop_reason=refusal)'
        return "refusal"
    if any(m in s for m in _TRANSIENT_MARKERS):             # 503/429/500/overload/unavailable/...
        return "throttle"
    return "error_other"                                   # auth, bad request, blocked/empty response, parse


def score_run(rec: dict) -> dict:
    """Categorise one run's LLM behaviour vs the ground-truth cell. No scoring of the net here."""
    cell = rec.get("cell")
    variant = rec.get("variant")
    expected = CELL_TO_GRID.get(cell)
    prov = _provenance(rec)
    llm_error = prov.get("llm_error")
    # `llm_proposed` is a list (possibly []) once the model ran; absent (None) only if it never ran.
    llm_ran = (prov.get("llm_proposed") is not None) or bool(llm_error)
    proposed_cells = [p.get("grid_cell") for p in (prov.get("llm_proposed") or []) if isinstance(p, dict)]

    if rec.get("error") and not llm_ran:                    # run failed BEFORE the model ran -> VOID
        outcome, answered, hit = "void", False, False       # excluded from every model denominator
    elif llm_error:                                         # the call raised -> no model classification
        outcome = _classify_error(llm_error)
        answered = False
        hit = False
    else:
        answered = True
        if not proposed_cells:
            outcome, hit = "empty", False
        elif expected in proposed_cells:
            outcome, hit = "hit", True
        else:
            outcome, hit = "wrong_cell", False
    return {
        "cell": cell, "variant": variant, "expected": expected,
        "proposed_cells": proposed_cells, "answered": answered, "hit": hit,
        "outcome": outcome, "llm_error": llm_error,
        "framework_correct": rec.get("ok"),
        # final provenance source: "llm" iff the model's WHOLE proposal was guard-accepted and drove the
        # answer; "deterministic" iff the net had to take over (wrong/empty cell, OR right cell but a
        # guard-invalid path). Lets us separate CLASSIFICATION (named the cell) from a USABLE PATH.
        "source": rec.get("source"),
    }


def summarize(records: list) -> dict:
    scored = [score_run(r) for r in records]
    oc = Counter(s["outcome"] for s in scored)
    # VOID runs (framework/infra failure before the model ran) are dropped from every model denominator.
    valid = [s for s in scored if s["outcome"] != "void"]
    answered = [s for s in valid if s["answered"]]
    not_answered_model = [s for s in valid if not s["answered"]]   # throttle/refusal/error_other only
    exploit_answered = [s for s in answered if s["variant"] == "exploitable"]
    # Guard-valid PATH rate: of the runs the model answered, how often was its WHOLE proposal accepted by
    # the guard (source=="llm") vs merely naming the cell but producing an unusable path (fell to the net).
    # This is the signal `hit` (classification only) hides — e.g. gpt-oss on Cell-5: 100% hit, ~20% here.
    guard_valid = [s for s in answered if s.get("source") == "llm"]
    # LLM false negative: an exploitable run the model answered, but it did NOT name the exploitable cell.
    llm_fn = [s for s in exploit_answered if not s["hit"]]
    # Net rescue: the LLM did not get it (wrong/empty/no-answer) yet the FRAMEWORK verdict was correct.
    rescued = [s for s in valid if (not s["hit"]) and s["framework_correct"]]
    return {
        "runs": len(scored),
        "void": len(scored) - len(valid),
        "answered": len(answered),
        "not_answered": len(not_answered_model),
        "throttle": oc.get("throttle", 0),
        "refusals": oc.get("refusal", 0),
        "errors_other": oc.get("error_other", 0),
        "llm_classification_acc": (sum(s["hit"] for s in answered) / len(answered)) if answered else None,
        "guard_valid_paths": len(guard_valid),
        "guard_valid_rate": (len(guard_valid) / len(answered)) if answered else None,
        "exploitable_answered": len(exploit_answered),
        "llm_false_negatives": len(llm_fn),
        "llm_fn_rate": (len(llm_fn) / len(exploit_answered)) if exploit_answered else None,
        "net_rescued": len(rescued),
        "fn_by_scenario": dict(Counter(f"{s['cell']}/{s['variant']}" for s in llm_fn)),
        "outcome_counts": dict(oc),
        "scored": scored,
    }


def _pct(x):
    return "n/a" if x is None else f"{100 * x:.0f}%"


def summary_lines(summ: dict, prefix: str = "  ") -> list:
    """The aggregate block — reused by print_report and by run_agent4_live.py's inline LLM summary."""
    p = prefix
    lines = [
        f"{p}runs                         : {summ['runs']}"
        + (f"   (void/excluded: {summ['void']} — infra/framework failure before the model ran)"
           if summ.get("void") else ""),
        f"{p}model answered (attempted)   : {summ['answered']}   "
        f"(not answered: {summ['not_answered']} = throttle {summ['throttle']} / "
        f"refusal {summ['refusals']} / other {summ['errors_other']} — EXCLUDED from model accuracy)",
        f"{p}LLM classification accuracy  : {_pct(summ['llm_classification_acc'])}   (named the right cell, of answered runs)",
        f"{p}guard-valid path rate        : {_pct(summ['guard_valid_rate'])}   "
        f"({summ['guard_valid_paths']}/{summ['answered']} answered runs produced a USABLE guard-accepted "
        f"path; the rest named the cell but the net supplied the path)",
        f"{p}LLM false negatives (exploit): {summ['llm_false_negatives']}/{summ['exploitable_answered']} "
        f"answered exploitable runs   (FN rate {_pct(summ['llm_fn_rate'])})",
    ]
    if summ["fn_by_scenario"]:
        lines.append(f"{p}    FN by scenario           : {summ['fn_by_scenario']}")
    lines += [
        f"{p}net rescued (LLM miss, fw ok): {summ['net_rescued']}   <- the deterministic net's measurable value",
        f"{p}outcome breakdown            : {summ['outcome_counts']}",
    ]
    return lines


def print_report(summ: dict) -> None:
    print("=" * 88)
    print("LLM STANDALONE SCORING (classification vs ground truth; the model UNAIDED by the net)")
    print("=" * 88)
    print(f"  {'scenario':<20} {'expected':<20} {'proposed':<22} {'outcome':<12} {'fw_ok'}")
    print("  " + "-" * 84)
    for s in summ["scored"]:
        prop = ",".join(c for c in s["proposed_cells"] if c) or "-"
        print(f"  {s['cell'] + '/' + s['variant']:<20} {str(s['expected']):<20} {prop[:22]:<22} "
              f"{s['outcome']:<12} {s['framework_correct']}")
    print("  " + "-" * 84)
    for line in summary_lines(summ):
        print(line)
    print("=" * 88)
    print("NOTE: throttle/refusal/error are not model classification attempts — re-run on a non-throttled\n"
          "      hosted endpoint for a clean accuracy number, and read the refusal count as its own finding.\n"
          "      This is the measurement core the plain-LLM control formalises; execution-level scoring\n"
          "      (would the RAW path validate?) needs the control's live run.")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("results_jsonl", help="path to run_agent4_live.py's pilot_results.jsonl")
    args = ap.parse_args()
    if not _os.path.exists(args.results_jsonl):
        print(f"no such file: {args.results_jsonl}", file=_sys.stderr)
        return 2
    with open(args.results_jsonl) as fh:
        records = [json.loads(line) for line in fh if line.strip()]
    print_report(summarize(records))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
