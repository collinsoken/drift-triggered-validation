"""run_agent4_live.py — Agent 4 (LangGraph) live driver + formal pilot. Runs on the SANDBOX machine.

This is the framework's live driver (it supersedes run_pipeline_live.py): instead of an inline
enumerate/validate loop, it drives each drift event through the real Agent-4 graph
(recon -> enumerate -> validate -> [refine] -> aggregate) and reports the richer final_verdict Agent 4
owns — the scenario verdict, iterations, and time-to-validated-proof (drift injection -> last proof).

Modes:
  * single run  — one cell/variant.
  * --all       — all ten scenarios (5 cells x exploitable/lookalike), optionally repeated --trials
                  times; the --all run at the locked trial count is the Phase-1 accuracy run.

LLM arm: --use-llm routes Agent 2 through the open-weights proposer (Option B). The deterministic net
still backs it, so --use-llm can only add signal. The capped refine loop (MAX_ITERATIONS, state.py) only
fires on an unresolved (`ambiguous`) pass with a model present — i.e. essentially never on the 10
scripted scenarios (they all classify); it exists for novel/future drift.

Prerequisites (on the sandbox):
    pip install -r requirements.txt        # now includes langgraph
    terraform apply
    terraform output -json sandbox > sandbox.json
    export DRIFT_EXTERNAL_ID="<same as TF_VAR_external_id_secret>"   # needed for cell2
    pip install google-genai ; export GOOGLE_API_KEY=...            # only if --use-llm

Reproduction command for the Phase-1 framework run (see CLAUDE.md for the canonical how-to-run-everything):
    python verification/run_agent4_live.py --sandbox-json sandbox.json --all --use-llm \
      --trials 30 --inter-trial-seconds 20 --settle-seconds 10 \
      --llm-provider bedrock --llm-model deepseek.v3.2 --llm-region us-east-1 \
      --results-log framework_results.jsonl

Other handy forms (one cell, or revert the sandbox without running):
    python verification/run_agent4_live.py --sandbox-json sandbox.json --cell cell2 --variant exploitable
    python verification/run_agent4_live.py --sandbox-json sandbox.json --cell cell5 --revert-only

Safety: every run reverts to baseline in a finally block unless --no-revert. Keep the machine awake for
a long --all run (a sleep severs the network mid-boto3 call; the bounded timeouts fail it fast).
"""
from __future__ import annotations

import argparse
import json
import os as _os
import sys as _sys
import time as _time
from datetime import datetime, timezone
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))  # repo root on path

import botocore.session

from agent import config
from agent.state import PipelineState
from agent.agent1.iam_recon import build_full_graph_live
from agent.agent3.aws import AwsClients
from agent.agent4.nodes import AgentDeps
from agent.agent4.graph import run_pipeline
from harness.drift_harness import DriftHarness
from verification.score_llm import summarize as _llm_summarize, summary_lines as _llm_summary_lines

# Ground truth per variant. Agent 4 may also return "ambiguous" (unresolved) — which is neither, so it
# fails the scenario check (it should never occur on the ten scripted scenarios; if it does, investigate).
EXPECTED = {"exploitable": "exploitable", "lookalike": "not_exploitable"}
CELLS = ("cell1", "cell2", "cell3", "cell4", "cell5")
VARIANTS = ("exploitable", "lookalike")


def _build_llm(args):
    if not args.use_llm:
        return None
    from agent.agent2 import llm_client as lc  # lazy
    prov = args.llm_provider
    print(f"[llm] Agent 2 via {prov}: {args.llm_model} (retries={args.llm_retries}, log -> {args.llm_log})")
    if prov == "google":
        return lc.make_google_llm(model=args.llm_model, log_path=args.llm_log, retries=args.llm_retries)
    if prov == "openai-compatible":
        if not args.llm_base_url:
            raise SystemExit("--llm-base-url is required for --llm-provider openai-compatible")
        return lc.make_openai_compatible_llm(model=args.llm_model, base_url=args.llm_base_url,
                                             api_key_env=args.llm_key_env or "OPENAI_API_KEY",
                                             log_path=args.llm_log, retries=args.llm_retries)
    if prov == "bedrock":
        return lc.make_bedrock_llm(model=args.llm_model, region=args.llm_region,
                                   log_path=args.llm_log, retries=args.llm_retries,
                                   max_tokens=args.llm_max_tokens)
    return lc.make_anthropic_llm(model=args.llm_model, log_path=args.llm_log, retries=args.llm_retries)


def _append_jsonl(path, obj):
    """Append one JSON object as a line. Best-effort: a logging failure never breaks a run."""
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(obj, default=str) + "\n")
    except OSError:
        pass


def run_one(cell, variant, *, harness, aws, session, region, prefix, settle, llm, do_revert,
            results_log=None, trial=1, verbose=True, measure_settle=False):
    """Fire one scenario, drive it through the Agent-4 graph, return a result row; revert in finally.

    Also appends ONE line to `results_log` (the durable per-run record): the scenario verdict, iterations,
    time-to-validated-proof, the stage timings, and the full per-iteration provenance_trail (every pass's
    source / accepted / rejected cells / fallback / RAW llm proposals). This is the structured companion
    to the raw prompt/response log the LoggingLLM writes, so the loop's attempts are fully recoverable."""
    expected = EXPECTED[variant]
    row = {"cell": cell, "variant": variant, "expected": expected, "verdict": None, "ok": None,
           "iterations": None, "proof_s": None, "source": None, "error": None, "propagation_s": None}
    fv: dict = {}
    try:
        drift_event = harness.fire(cell, variant, measure=measure_settle)
        row["propagation_s"] = harness.last_propagation_seconds
        if verbose:
            prop = row["propagation_s"]
            extra = f"; drift observable after {prop:.0f}s" if prop is not None else ""
            print(f"\n[harness] {cell}/{variant} injected; settled {settle}s{extra}")
        # Re-scan AFTER the drift so recon sees the drifted account. (Agent 4's recon node reshapes this
        # fresh PMapper graph into the roster; the refine loop re-asks the model, it does NOT re-scan.)
        pmapper_graph = build_full_graph_live(session, region)
        deps = AgentDeps(pmapper_graph=pmapper_graph, s3_client=aws.client("s3"), aws=aws,
                         sandbox_prefix=prefix, llm=llm)
        state = PipelineState(run_id=drift_event.run_id, drift_event=drift_event)
        out = run_pipeline(state, deps)
        fv = out.final_verdict or {}
        row["verdict"] = fv.get("scenario_verdict")
        row["iterations"] = fv.get("iterations")
        row["proof_s"] = fv.get("drift_to_proof_seconds")
        row["source"] = (fv.get("provenance") or {}).get("source")
        row["ok"] = (row["verdict"] == expected)
        if verbose:
            prov = fv.get("provenance") or {}
            print(f"[agent4] verdict={row['verdict']} (expected {expected}) "
                  f"iterations={row['iterations']} time-to-proof={row['proof_s']:.2f}s"
                  + (f" source={prov.get('source')} agrees={prov.get('agrees_with_deterministic')}"
                     f" fallback={prov.get('used_fallback')}" if prov else "")
                  + f"  -> [{'PASS' if row['ok'] else 'FAIL'}]")
            print(f"           {fv.get('evidence')}")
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
        "ts": datetime.now(timezone.utc).isoformat(), "trial": trial,
        "cell": cell, "variant": variant, "expected": expected,
        "scenario_verdict": row["verdict"], "ok": row["ok"], "iterations": row["iterations"],
        "drift_to_proof_seconds": row["proof_s"], "source": row["source"],
        "decisive_path_id": fv.get("decisive_path_id"), "evidence": fv.get("evidence"),
        "provenance": fv.get("provenance"), "provenance_trail": fv.get("provenance_trail"),
        "stages": fv.get("stages"), "error": row["error"],
        "propagation_seconds": row["propagation_s"],
    }
    _append_jsonl(results_log, record)
    row["record"] = record          # stashed so _print_summary can score the LLM standalone inline
    return row


def _print_summary(rows, llm_active=False):
    print("\n" + "=" * 92)
    print("AGENT 4 PILOT SUMMARY  (SYSTEM = framework: LLM guarded + deterministic net)")
    print("=" * 92)
    print(f"  {'scenario':<20} {'verdict':<16} {'expected':<16} {'iters':<6} {'proof(s)':<9} "
          f"{'source':<13} result")
    print("  " + "-" * 88)
    for r in rows:
        name = f"{r['cell']}/{r['variant']}"
        if r["error"]:
            print(f"  {name:<20} {'ERROR':<16} {r['expected']:<16} {'-':<6} {'-':<9} {'-':<13} {r['error']}")
            continue
        proof = f"{r['proof_s']:.2f}" if isinstance(r["proof_s"], (int, float)) else "-"
        print(f"  {name:<20} {str(r['verdict']):<16} {r['expected']:<16} {str(r['iterations']):<6} "
              f"{proof:<9} {str(r['source']):<13} {'PASS' if r['ok'] else 'FAIL'}")
    print("  " + "-" * 88)
    done = [r for r in rows if not r["error"]]
    passes = sum(1 for r in done if r["ok"])
    negs = [r for r in done if r["variant"] == "lookalike"]
    pos = [r for r in done if r["variant"] == "exploitable"]
    fp = sum(1 for r in negs if r["verdict"] == "exploitable")
    tp = sum(1 for r in pos if r["verdict"] == "exploitable")
    amb = sum(1 for r in done if r["verdict"] == "ambiguous")
    errs = sum(1 for r in rows if r["error"])
    proofs = [r["proof_s"] for r in done if isinstance(r["proof_s"], (int, float))]
    print(f"  scenario accuracy        : {passes}/{len(done)} correct" + (f"  ({errs} errored)" if errs else ""))
    if negs:
        print(f"  false-positive rate      : {fp}/{len(negs)} negatives called exploitable "
              f"({100*fp/len(negs):.0f}%)   <- headline vs CSPM")
    if pos:
        print(f"  recall (true positives)  : {tp}/{len(pos)} exploitable drifts caught ({100*tp/len(pos):.0f}%)")
    print(f"  ambiguous (abstain)      : {amb}  (expected 0 on the scripted scenarios)")
    if proofs:
        print(f"  time-to-validated-proof  : mean {sum(proofs)/len(proofs):.2f}s, max {max(proofs):.2f}s "
              f"(feeds the Phase-2 race)")
    props = [r["propagation_s"] for r in done if isinstance(r.get("propagation_s"), (int, float))]
    print("=" * 92)
    if props:
        sp = sorted(props)

        def _pctl(p):
            return sp[min(len(sp) - 1, int(round((p / 100.0) * (len(sp) - 1))))]

        import math as _math
        suggested = int(_math.ceil(_pctl(99))) + 5   # 99th pct + 5s margin (poll-granularity + read latency)
        print("SETTLE CALIBRATION  (--measure-settle: real propagation to observable, 1s poll granularity)")
        print(f"  drift observable after   : min {min(sp):.0f}s / median {_pctl(50):.0f}s / "
              f"p95 {_pctl(95):.0f}s / p99 {_pctl(99):.0f}s / max {max(sp):.0f}s   (n={len(sp)})")
        print(f"  suggested --settle-seconds: {suggested}   (p99 + 5s margin — the 99th-percentile rule)")
        print("  (if p99 ≈ the --settle-seconds you ran with, some drifts never confirmed in budget — raise it + re-measure)")
        print("=" * 92)
    print("NOTE: time-to-proof here INCLUDES the settle wait and is measured from drift injection (t=0).\n"
          "      " + ("Set --settle-seconds to the suggestion above for the measured run."
                      if props else
                      "Re-run with --measure-settle to calibrate --settle-seconds from real propagation."))

    # Inline LLM-standalone breakdown (only when the LLM arm actually ran). The block above measures the
    # SYSTEM; this measures the MODEL unaided — how often it named the right cell, its false negatives, and
    # the not-answered split (throttle / refusal / other), so the net's rescue is explicit, not hidden.
    if llm_active:
        records = [r["record"] for r in rows if r.get("record")]
        if records:
            print("\n" + "=" * 92)
            print("LLM STANDALONE  (the MODEL unaided by the net — classification vs ground truth)")
            print("=" * 92)
            for line in _llm_summary_lines(_llm_summarize(records)):
                print(line)
            print("=" * 92)
            print("Full per-run categories + the raw proposals: verification/score_llm.py <results-jsonl>.")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sandbox-json", required=True, help="path to `terraform output -json sandbox`")
    ap.add_argument("--cell", choices=CELLS, help="single-run mode (omit with --all)")
    ap.add_argument("--variant", choices=VARIANTS, help="required for a single run unless --revert-only")
    ap.add_argument("--all", action="store_true", help="run all ten scenarios (the pilot)")
    ap.add_argument("--trials", type=int, default=1, help="repeat each scenario N times (--trials 5 = formal pilot)")
    ap.add_argument("--use-llm", action="store_true", help="route Agent 2 through the open-weights proposer")
    ap.add_argument("--llm-model", default="gemma-4-31b-it", help="model id (default = Gemma, free tier)")
    ap.add_argument("--llm-provider", default="google",
                    choices=("google", "openai-compatible", "bedrock", "anthropic"))
    ap.add_argument("--llm-region", default=None,
                    help="AWS region for --llm-provider bedrock (else AWS_REGION / AWS_DEFAULT_REGION)")
    ap.add_argument("--llm-max-tokens", type=int, default=8192,
                    help="Bedrock output-token cap (reasoning models spend this on their chain-of-thought; "
                         "raise it if a reasoning arm truncates with stopReason=max_tokens)")
    ap.add_argument("--llm-base-url", default=None, help="base URL (openai-compatible)")
    ap.add_argument("--llm-key-env", default=None, help="env var holding the API key (openai-compatible)")
    ap.add_argument("--llm-retries", type=int, default=5)
    ap.add_argument("--llm-log", default="pilot_llm_log.jsonl", help="raw prompt/response log (LoggingLLM)")
    ap.add_argument("--results-log", default="pilot_results.jsonl",
                    help="durable per-run record: verdict, iterations, time-to-proof, provenance trail")
    ap.add_argument("--region", default=None)
    ap.add_argument("--settle-seconds", type=float, default=10.0,
                    help="pilot-calibrated fixed settle wait (seconds): config propagation plus a pipeline "
                         "enforcement margin, set from the pilot's 99th-percentile propagation delay")
    ap.add_argument("--inter-trial-seconds", type=float, default=0.0,
                    help="pause between trials so the IAM rate limit recovers and time-to-proof isn't "
                         "inflated by throttle->recon-retry backoff (the packed-pilot 255s tail). Use for "
                         "a clean time-to-proof that feeds Phase 2; 0 = packed (fine for accuracy only).")
    ap.add_argument("--measure-settle", action="store_true",
                    help="time real eventual-consistency propagation per run (poll read-after-write until the "
                         "drift is observable) and print a settle-window calibration; verdict path unchanged")
    ap.add_argument("--no-revert", action="store_true")
    ap.add_argument("--revert-only", action="store_true", help="just restore the baseline for --cell and exit")
    args = ap.parse_args()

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

    print(f"account {sandbox['account_id']}  region {region}  prefix {prefix}  (Agent 4 / LangGraph)")

    if args.revert_only:
        if not args.cell:
            ap.error("--revert-only needs --cell")
        harness.revert(args.cell)
        print(f"[revert-only] {args.cell} restored to baseline.")
        return 0

    do_revert = not args.no_revert

    if args.all:
        if not external_id:
            print("[warn] DRIFT_EXTERNAL_ID not set — cell2 runs will error.", file=_sys.stderr)
        llm = _build_llm(args)
        rows = []
        for t in range(1, args.trials + 1):
            if args.trials > 1:
                print(f"\n########## trial {t}/{args.trials} ##########")
            for cell in CELLS:
                for variant in VARIANTS:
                    rows.append(run_one(cell, variant, harness=harness, aws=aws, session=session,
                                        region=region, prefix=prefix, settle=args.settle_seconds,
                                        llm=llm, do_revert=do_revert, measure_settle=args.measure_settle,
                                        results_log=args.results_log, trial=t))
                    # Inter-trial pause: lets the account's IAM rate limit recover between the recon-heavy
                    # trials, so time-to-proof is not inflated by throttle->recon-retry backoff (the
                    # 255s tail seen in the packed pilot). Phase 2 races time-to-proof, so this keeps it
                    # clean. 0 = packed (fine for accuracy, which is contention-insensitive).
                    if args.inter_trial_seconds > 0:
                        _time.sleep(args.inter_trial_seconds)
        _print_summary(rows, llm_active=(llm is not None))
        print(f"[logs] raw LLM calls -> {args.llm_log} ; per-run results -> {args.results_log}")
        return 1 if any((r["error"] or not r["ok"]) for r in rows) else 0

    if not args.cell or not args.variant:
        ap.error("single-run mode needs --cell and --variant (or --all, or --revert-only)")
    llm = _build_llm(args)
    row = run_one(args.cell, args.variant, harness=harness, aws=aws, session=session, region=region,
                  prefix=prefix, settle=args.settle_seconds, llm=llm, do_revert=do_revert,
                  measure_settle=args.measure_settle, results_log=args.results_log, trial=1)
    if do_revert:
        print(f"[safety] {args.cell} reverted to baseline.")
    return 0 if (row["ok"] and not row["error"]) else 1


if __name__ == "__main__":
    _sys.exit(main())
