"""score_control.py — score the plain-LLM control vs ground truth, from a control_results JSONL.

WHY THIS EXISTS
The control is the bare held-fixed model asked for ONE direct exploitable/not_exploitable verdict from the
same Agent-1 facts — no guard, no live validation, no deterministic net (agent/control/plain_llm.py). Its
false-positive rate on the LOOKALIKE variants, set against the framework's 0/25, is the Experiment-2
headline: the measurable value of the validation architecture.

Every run is categorised into exactly one outcome:
  answered with a usable verdict (scored for FP / recall / accuracy):
    * correct          — verdict == ground truth.
    * false_positive   — a LOOKALIKE (non-exploitable) the model called "exploitable"  <- the headline.
    * false_negative   — an EXPLOITABLE drift the model called "not_exploitable".
    * abstain          — the model said "ambiguous" (neither). Mirrors the framework's abstain convention:
                         never an exploitable-detection, so it is not an FP on a lookalike and not a TP on
                         an exploitable (it lowers recall, not precision). Counted in denominators,
                         reported separately. Expected ~0.
  answered but unusable:
    * unparsed         — the model returned text but no readable verdict. EXCLUDED from FP/recall/accuracy
                         (no verdict to score), reported separately. Expected ~0 for an instruct model.
  not answered (the model call raised) — EXCLUDED, split by cause (reusing score_llm's classifier):
    * throttle / refusal / error_other.
  void (the run failed BEFORE the model ran — e.g. a PMapper recon throttle) — EXCLUDED from everything.

Usage:
  python verification/score_control.py control_results.jsonl
  python verification/score_control.py control_results.jsonl --framework pilot_results.jsonl  # FP side-by-side
"""
from __future__ import annotations

import argparse
import json
import os as _os
import sys as _sys
from collections import Counter

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))  # project root on path

from verification.score_llm import _classify_error   # single source of truth for refusal/throttle/other

EXPECTED = {"exploitable": "exploitable", "lookalike": "not_exploitable"}

# answered-with-usable-verdict outcomes (the FP/recall/accuracy denominators)
SCORED_OUTCOMES = ("correct", "false_positive", "false_negative", "abstain")
# everything else is excluded from those denominators, reported separately
UNUSABLE_OUTCOMES = ("unparsed",)
NO_ANSWER_OUTCOMES = ("throttle", "refusal", "error_other")
VOID_OUTCOMES = ("void",)


def _model_ran(rec: dict) -> bool:
    """Did the model actually produce (or raise on) a call? True if the driver flagged it, or if we have
    a verdict or an llm_error to attribute to the model."""
    return bool(rec.get("llm_ran")) or (rec.get("verdict") is not None) or bool(rec.get("llm_error"))


def score_run(rec: dict) -> dict:
    """Categorise one control run vs its ground truth. Pure; offline-testable."""
    variant = rec.get("variant")
    expected = rec.get("expected") or EXPECTED.get(variant)
    verdict = rec.get("verdict")
    llm_error = rec.get("llm_error")
    run_error = rec.get("error")

    if run_error and not _model_ran(rec):                 # failed before the model ran -> VOID
        outcome = "void"
    elif llm_error:                                       # the model call raised -> not answered
        outcome = _classify_error(llm_error)
    elif verdict is None:                                 # answered, but no readable verdict
        outcome = "unparsed"
    elif verdict == "ambiguous":
        outcome = "abstain"
    elif verdict == expected:
        outcome = "correct"
    elif variant == "lookalike":                          # non-exploitable called exploitable
        outcome = "false_positive"
    else:                                                 # exploitable called not_exploitable
        outcome = "false_negative"
    return {"cell": rec.get("cell"), "variant": variant, "expected": expected,
            "verdict": verdict, "outcome": outcome, "llm_error": llm_error}


def summarize(records: list) -> dict:
    scored = [score_run(r) for r in records]
    oc = Counter(s["outcome"] for s in scored)
    scored_verdict = [s for s in scored if s["outcome"] in SCORED_OUTCOMES]   # usable-verdict runs
    negs = [s for s in scored_verdict if s["variant"] == "lookalike"]
    pos = [s for s in scored_verdict if s["variant"] == "exploitable"]
    fp = sum(1 for s in negs if s["verdict"] == "exploitable")
    tp = sum(1 for s in pos if s["verdict"] == "exploitable")
    correct = sum(1 for s in scored_verdict if s["outcome"] == "correct")
    return {
        "runs": len(scored),
        "void": oc.get("void", 0),
        "not_answered": sum(oc.get(o, 0) for o in NO_ANSWER_OUTCOMES),
        "throttle": oc.get("throttle", 0),
        "refusals": oc.get("refusal", 0),
        "errors_other": oc.get("error_other", 0),
        "unparsed": oc.get("unparsed", 0),
        "scored_verdict": len(scored_verdict),
        "accuracy": (correct / len(scored_verdict)) if scored_verdict else None,
        "negatives": len(negs),
        "false_positives": fp,
        "fp_rate": (fp / len(negs)) if negs else None,
        "positives": len(pos),
        "true_positives": tp,
        "recall": (tp / len(pos)) if pos else None,
        "abstain": oc.get("abstain", 0),
        "fp_by_scenario": dict(Counter(f"{s['cell']}/{s['variant']}"
                                       for s in scored_verdict if s["outcome"] == "false_positive")),
        "fn_by_scenario": dict(Counter(f"{s['cell']}/{s['variant']}"
                                       for s in scored_verdict if s["outcome"] == "false_negative")),
        "outcome_counts": dict(oc),
        "scored": scored,
    }


def framework_fp(records: list) -> dict:
    """Compute the framework's FP from a run_agent4_live pilot_results.jsonl, for the side-by-side line."""
    negs = [r for r in records if r.get("variant") == "lookalike" and not r.get("error")]
    fp = sum(1 for r in negs if r.get("scenario_verdict") == "exploitable")
    return {"negatives": len(negs), "false_positives": fp,
            "fp_rate": (fp / len(negs)) if negs else None}


def _pct(x):
    return "n/a" if x is None else f"{100 * x:.0f}%"


def summary_lines(summ: dict, prefix: str = "  ") -> list:
    p = prefix
    lines = [
        f"{p}runs                         : {summ['runs']}"
        + (f"   (void/excluded: {summ['void']} — infra/framework failure before the model ran)"
           if summ.get("void") else ""),
        f"{p}scored (usable verdict)      : {summ['scored_verdict']}   "
        f"(not answered: {summ['not_answered']} = throttle {summ['throttle']} / refusal {summ['refusals']}"
        f" / other {summ['errors_other']}; unparsed {summ['unparsed']} — all EXCLUDED)",
        f"{p}FALSE-POSITIVE rate          : {summ['false_positives']}/{summ['negatives']} lookalikes called "
        f"exploitable ({_pct(summ['fp_rate'])})   <- HEADLINE vs framework",
        f"{p}recall (true positives)      : {summ['true_positives']}/{summ['positives']} exploitable drifts "
        f"caught ({_pct(summ['recall'])})",
        f"{p}scenario accuracy            : {_pct(summ['accuracy'])}   ({summ['scored_verdict']} usable-verdict runs)",
        f"{p}abstain (ambiguous)          : {summ['abstain']}",
    ]
    if summ["fp_by_scenario"]:
        lines.append(f"{p}    FP by scenario           : {summ['fp_by_scenario']}")
    if summ["fn_by_scenario"]:
        lines.append(f"{p}    FN by scenario           : {summ['fn_by_scenario']}")
    lines.append(f"{p}outcome breakdown            : {summ['outcome_counts']}")
    return lines


def print_report(summ: dict, fw: dict | None = None) -> None:
    print("=" * 90)
    print("PLAIN-LLM CONTROL SCORING  (bare model, same facts, NO guard / validation / net)")
    print("=" * 90)
    print(f"  {'scenario':<20} {'expected':<18} {'verdict':<18} {'outcome'}")
    print("  " + "-" * 84)
    for s in summ["scored"]:
        print(f"  {s['cell'] + '/' + s['variant']:<20} {str(s['expected']):<18} "
              f"{str(s['verdict']):<18} {s['outcome']}")
    print("  " + "-" * 84)
    for line in summary_lines(summ):
        print(line)
    if fw is not None:
        print("  " + "-" * 84)
        print("  EXPERIMENT 2 — false positives, control vs framework (the architecture's value):")
        print(f"    plain-LLM control : {summ['false_positives']}/{summ['negatives']} ({_pct(summ['fp_rate'])})")
        print(f"    framework         : {fw['false_positives']}/{fw['negatives']} ({_pct(fw['fp_rate'])})")
        if summ["fp_rate"] is not None and fw["fp_rate"] is not None:
            if summ["fp_rate"] > fw["fp_rate"]:
                print("    -> the validation architecture prevents FPs the base model makes "
                      "(headline result).")
            else:
                print("    -> the base model matches the architecture on FPs here — honest finding: "
                      "validation is belt-and-suspenders for this model (a weaker headline).")
    print("=" * 90)


def _load(path: str) -> list:
    with open(path) as fh:
        return [json.loads(line) for line in fh if line.strip()]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("results_jsonl", help="path to run_control_live.py's control_results.jsonl")
    ap.add_argument("--framework", help="optional run_agent4_live pilot_results.jsonl for an FP side-by-side")
    args = ap.parse_args()
    if not _os.path.exists(args.results_jsonl):
        print(f"no such file: {args.results_jsonl}", file=_sys.stderr)
        return 2
    summ = summarize(_load(args.results_jsonl))
    fw = framework_fp(_load(args.framework)) if args.framework and _os.path.exists(args.framework) else None
    print_report(summ, fw)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
