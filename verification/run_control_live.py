"""run_control_live.py — the plain-LLM CONTROL live driver (Experiment 2). Runs on the SANDBOX machine.

The control is the bare held-fixed model (DeepSeek V3.2) given the SAME Agent-1 recon facts as the
framework and asked for ONE direct exploitable/not_exploitable verdict — no Agent-2 guard, no Agent-3 live
validation, no deterministic net (agent/control/plain_llm.py). This driver mirrors run_agent4_live.py
EXACTLY up to recon, then forks:

    harness.fire(cell, variant)                      # same drift, same settle
    build_full_graph_live(session, region)           # same PMapper scan of the drifted account
    build_agent1_graph(...)                          # same Agent-1 roster -> state.permission_graph
    judge(state, llm)                                 # <-- CONTROL: one direct verdict, nothing else

so the ONLY thing that differs from the framework run is the architecture under test. The model is the
held-fixed one (same adapter as the framework), so base-model effects are held constant and the FP gap to
the framework's false-positive count is attributable to the architecture, not the base model.

The control REQUIRES a model (there is no deterministic fallback — that is the point). Defaults are the
held-fixed arm: --llm-provider bedrock --llm-model deepseek.v3.2.

Prerequisites (on the sandbox) — identical to run_agent4_live.py:
    pip install -r requirements.txt
    terraform apply ; terraform output -json sandbox > sandbox.json
    export DRIFT_EXTERNAL_ID="<same as TF_VAR_external_id_secret>"       # needed for cell2
    # AWS creds via the standard chain (SigV4) for Bedrock; no API key needed.

Examples (from the drift-agent/ repo root):
    python verification/run_control_live.py --sandbox-json sandbox.json --all --trials 5
    python verification/run_control_live.py --sandbox-json sandbox.json --cell cell3 --variant lookalike
    python verification/run_control_live.py --sandbox-json sandbox.json \
        --all --trials 5 --framework pilot_results.jsonl          # FP side-by-side at the end

Safety: every run reverts to baseline in a finally block unless --no-revert.
"""
from __future__ import annotations

import argparse
import os as _os
import sys as _sys
import time as _time
from datetime import datetime, timezone
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))  # repo root on path

import botocore.session

from agent import config
from agent.state import PipelineState
from agent.agent1.iam_recon import build_full_graph_live, build_agent1_graph
from agent.agent3.aws import AwsClients
from agent.control.plain_llm import judge
from harness.drift_harness import DriftHarness
# Reuse the framework driver's model builder + jsonl appender so the control uses the IDENTICAL adapter,
# and the ground-truth / scenario grid stay in one place.
from verification.run_agent4_live import _build_llm, _append_jsonl, EXPECTED, CELLS, VARIANTS
from verification.score_control import summarize as _ctrl_summarize, summary_lines as _ctrl_lines, \
    framework_fp as _framework_fp, _load as _load_jsonl, _pct as _pct


def run_one(cell, variant, *, harness, aws, session, region, prefix, settle, llm, do_revert,
            results_log=None, trial=1, verbose=True, measure_settle=False, framing="plain"):
    """Fire one scenario, take the model's single direct verdict from the same Agent-1 facts, return a
    result row; revert in finally. Appends one line to `results_log` (the durable per-run record)."""
    expected = EXPECTED[variant]
    row = {"cell": cell, "variant": variant, "expected": expected, "verdict": None, "ok": None,
           "grid_cell": None, "llm_error": None, "error": None, "propagation_s": None, "llm_ran": False}
    rationale = ""
    actor = None
    try:
        drift_event = harness.fire(cell, variant, measure=measure_settle)
        row["propagation_s"] = harness.last_propagation_seconds
        if verbose:
            prop = row["propagation_s"]
            extra = f"; drift observable after {prop:.0f}s" if prop is not None else ""
            print(f"\n[harness] {cell}/{variant} injected; settled {settle}s{extra}")
        # Same PMapper re-scan + Agent-1 roster the framework builds — the control's evidence is identical.
        pmapper_graph = build_full_graph_live(session, region)
        pg, _unresolved = build_agent1_graph(pmapper_graph, drift_event, aws.client("s3"), prefix)
        state = PipelineState(run_id=drift_event.run_id, drift_event=drift_event, permission_graph=pg)
        res = judge(state, llm, framing=framing)   # the control: one direct verdict, no net
        row["llm_ran"] = True                   # judge() always calls the model (verdict or llm_error)
        row["verdict"] = res.verdict
        row["grid_cell"] = res.grid_cell
        row["llm_error"] = res.llm_error
        actor = res.actor
        rationale = res.rationale
        row["ok"] = (res.verdict == expected)
        if verbose:
            tag = res.llm_error or f"verdict={res.verdict} (expected {expected}) cell={res.grid_cell}"
            mark = "PASS" if row["ok"] else ("NO-ANSWER" if res.llm_error else "FAIL")
            print(f"[control] {tag}  -> [{mark}]")
            if rationale:
                print(f"          {rationale}")
    except Exception as e:  # noqa: BLE001
        row["error"] = f"{type(e).__name__}: {e}"
        if verbose:
            print(f"[error] {cell}/{variant}: {row['error']}", file=_sys.stderr)
    finally:
        if do_revert:
            try:
                harness.revert(cell)
            except Exception as e:  # noqa: BLE001
                print(f"[safety] COULD NOT auto-revert {cell}: {type(e).__name__}: {e}. "
                      f"Re-run with --cell {cell} --revert-only.", file=_sys.stderr)
    record = {
        "ts": datetime.now(timezone.utc).isoformat(), "trial": trial, "system": "plain_llm_control",
        "framing": framing,
        "cell": cell, "variant": variant, "expected": expected,
        "verdict": row["verdict"], "ok": row["ok"], "grid_cell": row["grid_cell"], "actor": actor,
        "rationale": rationale, "llm_error": row["llm_error"], "llm_ran": row["llm_ran"],
        "error": row["error"], "propagation_seconds": row["propagation_s"],
    }
    _append_jsonl(results_log, record)
    row["record"] = record
    return row


def _print_summary(rows, framework_path=None):
    records = [r["record"] for r in rows if r.get("record")]
    summ = _ctrl_summarize(records)
    print("\n" + "=" * 90)
    print("PLAIN-LLM CONTROL PILOT SUMMARY  (bare model, same facts, NO guard / validation / net)")
    print("=" * 90)
    print(f"  {'scenario':<20} {'verdict':<18} {'expected':<16} result")
    print("  " + "-" * 84)
    for r in rows:
        name = f"{r['cell']}/{r['variant']}"
        if r["error"]:
            print(f"  {name:<20} {'RUN-ERROR':<18} {r['expected']:<16} {r['error']}")
            continue
        if r["llm_error"]:
            print(f"  {name:<20} {'NO-ANSWER':<18} {r['expected']:<16} {r['llm_error']}")
            continue
        mark = "PASS" if r["ok"] else "FAIL"
        print(f"  {name:<20} {str(r['verdict']):<18} {r['expected']:<16} {mark}")
    print("  " + "-" * 84)
    for line in _ctrl_lines(summ):
        print(line)
    fw = None
    if framework_path and _os.path.exists(framework_path):
        fw = _framework_fp(_load_jsonl(framework_path))
        print("  " + "-" * 84)
        print("  EXPERIMENT 2 — false positives, control vs framework (the architecture's value):")
        print(f"    plain-LLM control : {summ['false_positives']}/{summ['negatives']} ({_pct(summ['fp_rate'])})")
        print(f"    framework         : {fw['false_positives']}/{fw['negatives']} ({_pct(fw['fp_rate'])})")
    print("=" * 90)
    print("Full per-run categories: verification/score_control.py <results-jsonl> [--framework <pilot>].")
    return summ


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sandbox-json", required=True, help="path to `terraform output -json sandbox`")
    ap.add_argument("--cell", choices=CELLS, help="single-run mode (omit with --all)")
    ap.add_argument("--variant", choices=VARIANTS, help="required for a single run unless --revert-only")
    ap.add_argument("--all", action="store_true", help="run all ten scenarios (the control pilot)")
    ap.add_argument("--trials", type=int, default=1, help="repeat each scenario N times (--trials 5)")
    # Model flags — the control REQUIRES a model; defaults are the held-fixed arm (Bedrock V3.2).
    ap.add_argument("--llm-model", default="deepseek.v3.2", help="held-fixed model id (same as the framework)")
    ap.add_argument("--llm-provider", default="bedrock",
                    choices=("google", "openai-compatible", "bedrock", "anthropic"))
    ap.add_argument("--llm-region", default=None,
                    help="AWS region for --llm-provider bedrock (else AWS_REGION / AWS_DEFAULT_REGION)")
    ap.add_argument("--llm-max-tokens", type=int, default=8192, help="Bedrock output-token cap")
    ap.add_argument("--llm-base-url", default=None, help="base URL (openai-compatible)")
    ap.add_argument("--llm-key-env", default=None, help="env var holding the API key (openai-compatible)")
    ap.add_argument("--llm-retries", type=int, default=5)
    ap.add_argument("--prompt-framing", default="plain", choices=("plain", "coached"),
                    help="judge-standard rule level: 'plain' (default — defines the label only, the honest "
                         "isolate) or 'coached' (also enumerates blocker types — the robustness arm that "
                         "measures prompt effectiveness). Recorded per trial so the two arms stay separable.")
    ap.add_argument("--llm-log", default="control_llm_log.jsonl", help="raw prompt/response log (LoggingLLM)")
    ap.add_argument("--results-log", default="control_results.jsonl",
                    help="durable per-run record: verdict, grid_cell, rationale, llm_error")
    ap.add_argument("--framework", default=None,
                    help="optional run_agent4_live pilot_results.jsonl for an FP side-by-side at the end")
    ap.add_argument("--region", default=None)
    ap.add_argument("--settle-seconds", type=float, default=10.0,
                    help="pilot-calibrated fixed settle wait (seconds); same value the framework run uses")
    ap.add_argument("--inter-trial-seconds", type=float, default=0.0,
                    help="pause between trials so packed recon doesn't throttle the IAM rate limit into "
                         "void runs; 0 = packed")
    ap.add_argument("--measure-settle", action="store_true", help="also time real propagation per run")
    ap.add_argument("--no-revert", action="store_true")
    ap.add_argument("--revert-only", action="store_true", help="just restore the baseline for --cell and exit")
    args = ap.parse_args()
    args.use_llm = True   # the control is the model: always build the adapter via the shared _build_llm

    sandbox = config.load_sandbox(args.sandbox_json)
    region = args.region or sandbox.get("region") or config.region()
    prefix = sandbox["prefix"]
    aws = AwsClients(region)
    session = botocore.session.get_session()
    try:
        external_id = config.external_id_secret()
    except Exception:  # noqa: BLE001
        external_id = ""
    harness = DriftHarness(sandbox, aws, external_id, settle_seconds=args.settle_seconds)

    print(f"account {sandbox['account_id']}  region {region}  prefix {prefix}  "
          f"(PLAIN-LLM CONTROL, framing={args.prompt_framing})")

    if args.revert_only:
        if not args.cell:
            ap.error("--revert-only needs --cell")
        harness.revert(args.cell)
        print(f"[revert-only] {args.cell} restored to baseline.")
        return 0

    do_revert = not args.no_revert
    llm = _build_llm(args)

    if args.all:
        if not external_id:
            print("[warn] DRIFT_EXTERNAL_ID not set — cell2 runs will error.", file=_sys.stderr)
        rows = []
        for t in range(1, args.trials + 1):
            if args.trials > 1:
                print(f"\n########## trial {t}/{args.trials} ##########")
            for cell in CELLS:
                for variant in VARIANTS:
                    rows.append(run_one(cell, variant, harness=harness, aws=aws, session=session,
                                        region=region, prefix=prefix, settle=args.settle_seconds,
                                        llm=llm, do_revert=do_revert, measure_settle=args.measure_settle,
                                        results_log=args.results_log, trial=t, framing=args.prompt_framing))
                    if args.inter_trial_seconds > 0:   # spacing so packed recon doesn't throttle->void
                        _time.sleep(args.inter_trial_seconds)
        _print_summary(rows, framework_path=args.framework)
        print(f"[logs] raw LLM calls -> {args.llm_log} ; per-run results -> {args.results_log}")
        return 1 if any((r["error"] or not r["ok"]) for r in rows) else 0

    if not args.cell or not args.variant:
        ap.error("single-run mode needs --cell and --variant (or --all, or --revert-only)")
    row = run_one(args.cell, args.variant, harness=harness, aws=aws, session=session, region=region,
                  prefix=prefix, settle=args.settle_seconds, llm=llm, do_revert=do_revert,
                  measure_settle=args.measure_settle, results_log=args.results_log, trial=1,
                  framing=args.prompt_framing)
    if do_revert:
        print(f"[safety] {args.cell} reverted to baseline.")
    return 0 if (row["ok"] and not row["error"]) else 1


if __name__ == "__main__":
    _sys.exit(main())
