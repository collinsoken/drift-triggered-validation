"""score_prowler.py — score the Prowler CSPM baseline vs ground truth, from a prowler_results JSONL.

Prowler flags rule violations but can't prove exploitability, so this scorer's headline is its
**false-positive rate on the lookalikes** (non-exploitable drifts it flags anyway) set against the
framework's 0/25, plus its **cell-5 blind spot** (the IAM->Lambda->S3 chain Prowler structurally cannot
see — it has no mapped check, so it misses the exploitable variant). Same label space as the framework:
`exploitable` = Prowler flagged, `not_exploitable` = not flagged.

Every run is categorised:
  * correct            — Prowler's flag/no-flag matched ground truth.
  * false_positive     — a LOOKALIKE Prowler flagged.                        <- headline vs framework.
  * false_negative     — an EXPLOITABLE drift Prowler did NOT flag.
      - of which, `blind_spot` — the cell-5 exploitable misses (the reported cross-service blind spot).
  * error              — the scan failed to produce a verdict (excluded from the denominators).

Usage:
  python verification/score_prowler.py prowler_results.jsonl
  python verification/score_prowler.py prowler_results.jsonl --framework pilot_results.jsonl   # FP side-by-side
"""
from __future__ import annotations

import argparse
import os as _os
import sys as _sys
from collections import Counter

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))  # project root on path

from verification.score_control import framework_fp as _framework_fp, _pct as _pct, _load as _load_jsonl
from agent.baselines.prowler import BLIND_SPOT_CELLS   # cells with no applicable Prowler check (empty mapping)

EXPECTED = {"exploitable": "exploitable", "lookalike": "not_exploitable"}


def score_run(rec: dict) -> dict:
    variant = rec.get("variant")
    expected = rec.get("expected") or EXPECTED.get(variant)
    verdict = rec.get("verdict")
    if rec.get("error") or verdict is None:
        outcome = "error"
    elif verdict == expected:
        outcome = "correct"
    elif variant == "lookalike":
        outcome = "false_positive"
    else:
        outcome = "false_negative"
    blind = (outcome == "false_negative" and rec.get("cell") in BLIND_SPOT_CELLS)
    return {"cell": rec.get("cell"), "variant": variant, "expected": expected,
            "verdict": verdict, "outcome": outcome, "blind_spot": blind}


def summarize(records: list) -> dict:
    scored = [score_run(r) for r in records]
    oc = Counter(s["outcome"] for s in scored)
    valid = [s for s in scored if s["outcome"] != "error"]
    negs = [s for s in valid if s["variant"] == "lookalike"]
    pos = [s for s in valid if s["variant"] == "exploitable"]
    fp = sum(1 for s in negs if s["outcome"] == "false_positive")
    tp = sum(1 for s in pos if s["verdict"] == "exploitable")
    correct = sum(1 for s in valid if s["outcome"] == "correct")
    return {
        "runs": len(scored),
        "errors": oc.get("error", 0),
        "scored": len(valid),
        "accuracy": (correct / len(valid)) if valid else None,
        "negatives": len(negs),
        "false_positives": fp,
        "fp_rate": (fp / len(negs)) if negs else None,
        "positives": len(pos),
        "true_positives": tp,
        "recall": (tp / len(pos)) if pos else None,
        "false_negatives": sum(1 for s in pos if s["outcome"] == "false_negative"),
        "blind_spot_misses": sum(1 for s in valid if s["blind_spot"]),
        "fp_by_scenario": dict(Counter(f"{s['cell']}/{s['variant']}"
                                       for s in valid if s["outcome"] == "false_positive")),
        "fn_by_scenario": dict(Counter(f"{s['cell']}/{s['variant']}"
                                       for s in valid if s["outcome"] == "false_negative")),
        "outcome_counts": dict(oc),
        "rows": scored,
    }


def summary_lines(summ: dict, prefix: str = "  ") -> list:
    p = prefix
    lines = [
        f"{p}runs                         : {summ['runs']}"
        + (f"   (errored/excluded: {summ['errors']})" if summ.get("errors") else ""),
        f"{p}FALSE-POSITIVE rate          : {summ['false_positives']}/{summ['negatives']} lookalikes flagged "
        f"({_pct(summ['fp_rate'])})   <- HEADLINE vs framework",
        f"{p}recall (true positives)      : {summ['true_positives']}/{summ['positives']} exploitable drifts "
        f"flagged ({_pct(summ['recall'])})",
        f"{p}FALSE-NEGATIVE rate          : {summ['false_negatives']}/{summ['positives']} exploitable drifts "
        f"MISSED ({_pct(None if not summ['positives'] else summ['false_negatives']/summ['positives'])})   "
        f"<- CSPM's failure mode (recall)",
        f"{p}  of which blind-spot misses : {summ['blind_spot_misses']} with NO applicable Prowler check "
        f"(cell2 same-account trust, cell5 cross-service chain); the rest = check exists but didn't fire",
        f"{p}scenario accuracy            : {_pct(summ['accuracy'])}   ({summ['scored']} scored runs)",
    ]
    if summ["fp_by_scenario"]:
        lines.append(f"{p}    FP by scenario           : {summ['fp_by_scenario']}")
    if summ["fn_by_scenario"]:
        lines.append(f"{p}    FN by scenario           : {summ['fn_by_scenario']}")
    lines.append(f"{p}outcome breakdown            : {summ['outcome_counts']}")
    return lines


def print_report(summ: dict, fw: dict | None = None) -> None:
    print("=" * 90)
    print("PROWLER (CSPM) BASELINE SCORING  (flags rule violations; cannot prove exploitability)")
    print("=" * 90)
    print(f"  {'scenario':<20} {'expected':<18} {'verdict':<18} {'outcome'}")
    print("  " + "-" * 84)
    for s in summ["rows"]:
        tag = s["outcome"] + (" [blind-spot]" if s["blind_spot"] else "")
        print(f"  {s['cell'] + '/' + s['variant']:<20} {str(s['expected']):<18} {str(s['verdict']):<18} {tag}")
    print("  " + "-" * 84)
    for line in summary_lines(summ):
        print(line)
    if fw is not None:
        print("  " + "-" * 84)
        print("  EXPERIMENT 2 — false positives, CSPM vs framework (the exploitability-proof's value):")
        print(f"    Prowler (CSPM)   : {summ['false_positives']}/{summ['negatives']} ({_pct(summ['fp_rate'])})")
        print(f"    framework        : {fw['false_positives']}/{fw['negatives']} ({_pct(fw['fp_rate'])})")
    print("=" * 90)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("results_jsonl", help="path to run_prowler_live.py's prowler_results.jsonl")
    ap.add_argument("--framework", help="optional run_agent4_live pilot_results.jsonl for an FP side-by-side")
    args = ap.parse_args()
    if not _os.path.exists(args.results_jsonl):
        print(f"no such file: {args.results_jsonl}", file=_sys.stderr)
        return 2
    summ = summarize(_load_jsonl(args.results_jsonl))
    fw = _framework_fp(_load_jsonl(args.framework)) if args.framework and _os.path.exists(args.framework) else None
    print_report(summ, fw)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
