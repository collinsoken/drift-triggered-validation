"""run_pipeline_live.py — early live driver + mini-pilot (harness -> Agent 1 -> Agent 2 -> Agent 3).

DEPRECATED: superseded by run_agent4_live.py, which drives the full Agent-4 graph (incl. aggregation,
refine loop and time-to-proof). Kept for reference; use run_agent4_live.py for real runs.

Runs on the SANDBOX machine (real AWS creds). A thin stand-in for Agent 4 from before the orchestrator
existed: it fires a cell's drift, runs recon → enumeration → validation, prints the verdict, and reverts.

Two modes:
  * single run  — one cell/variant, optionally through the LLM proposer.
  * --all       — the MINI-PILOT: loops all ten scenarios (5 cells × exploitable/lookalike), optionally
                  repeated --trials times, and prints an accuracy + false-positive summary.

LLM arm: pass --use-llm to route Agent 2 through the open-weights proposer (Option B). The pipeline still
degrades to the deterministic classifier if the model errors/refuses/returns junk, so --use-llm can only
add signal, never break a run. We record per run whether the LLM drove the verdict (source=llm) or we
fell back, and whether it agreed with the deterministic baseline.

Prerequisites (on the sandbox):
    terraform apply
    terraform output -json sandbox > sandbox.json
    export DRIFT_EXTERNAL_ID="<same as TF_VAR_external_id_secret>"   # needed for cell2
    pip install google-genai ; export GOOGLE_API_KEY=...            # only if --use-llm

Examples (from the drift-agent/ repo root):
    python verification/run_pipeline_live.py --sandbox-json sandbox.json --cell cell2 --variant exploitable
    python verification/run_pipeline_live.py --sandbox-json sandbox.json --all --use-llm --trials 5
    python verification/run_pipeline_live.py --sandbox-json sandbox.json --cell cell5 --revert-only

Safety: every run reverts to baseline in a finally block unless --no-revert; validators are
assertion-based (scoped, reversible) and the harness restores the secure state.
"""
from __future__ import annotations

import argparse
import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))  # repo root on path

import botocore.session

from agent import config
from agent.state import PipelineState
from agent.agent1.iam_recon import build_agent1_graph, build_full_graph_live
from agent.agent2.attack_paths import enumerate_paths
from agent.agent2.llm_proposer import propose_paths
from agent.agent3 import dispatch
import agent.agent3.validators  # noqa: F401 — importing registers the five validators
from agent.agent3.aws import AwsClients
from harness.drift_harness import DriftHarness

# Ground truth per variant: an exploitable drift should validate exploitable; a lookalike should not.
EXPECTED = {"exploitable": "exploitable", "lookalike": "not_exploitable"}
CELLS = ("cell1", "cell2", "cell3", "cell4", "cell5")
VARIANTS = ("exploitable", "lookalike")


def _short(arn: str) -> str:
    return arn.split("/")[-1] if "/" in arn else arn.split(":")[-1]


def run_one(cell, variant, *, harness, aws, session, region, prefix, settle, llm, do_revert, verbose=True):
    """Fire one scenario end-to-end and return a result row. Reverts itself in a finally block.

    `llm` is either None (deterministic Agent 2) or a callable model client (Option B via propose_paths).
    Any exception is caught and recorded so an --all loop never aborts and never leaves drift in place."""
    expected = EXPECTED[variant]
    row = {"cell": cell, "variant": variant, "expected": expected, "verdict": None, "ok": None,
           "source": "deterministic", "agrees": None, "used_fallback": None, "llm_error": None,
           "n_paths": 0, "error": None}
    try:
        drift_event = harness.fire(cell, variant)
        if verbose:
            print(f"\n[harness] {cell}/{variant} injected; settled {settle}s; "
                  f"drift={[_short(c.arn) for c in drift_event.changed_resources]}")

        full = build_full_graph_live(session, region)
        pg, unresolved = build_agent1_graph(full, drift_event, aws.client("s3"), sandbox_prefix=prefix)
        if verbose:
            iam_n = len([n for n in pg.nodes if n.node_type != "s3_bucket"])
            s3_n = len([n for n in pg.nodes if n.node_type == "s3_bucket"])
            print(f"[agent1] roster: {iam_n} IAM, {s3_n} S3, {len(pg.edges)} edges; scoped_to={pg.scoped_to}"
                  + (f"; unresolved={unresolved}" if unresolved else ""))

        state = PipelineState(run_id=drift_event.run_id, drift_event=drift_event, permission_graph=pg)
        if llm is not None:
            pr = propose_paths(state, llm)           # Option B: LLM proposes, guard constrains, det. net
            paths = pr.paths
            row.update(source=pr.source, agrees=pr.agrees_with_deterministic,
                       used_fallback=pr.used_fallback, llm_error=pr.llm_error)
            if verbose:
                print(f"[agent2] source={pr.source} proposed={pr.proposed} accepted={pr.accepted} "
                      f"fallback={pr.used_fallback} agrees_det={pr.agrees_with_deterministic}"
                      + (f" llm_error={pr.llm_error}" if pr.llm_error else ""))
        else:
            paths = enumerate_paths(state)           # deterministic baseline (unchanged)
        row["n_paths"] = len(paths)
        if verbose:
            for p in paths:
                actor = _short(p.steps[0].principal) if p.steps else "(none)"
                print(f"  - {p.grid_cell}: actor={actor} target={_short(p.assertion_spec.target_arn)} "
                      f"check={p.assertion_spec.check}")

        verdicts = []
        for p in paths:
            res = dispatch.run_validation(p, aws)
            verdicts.append(res.verdict)
            if verbose:
                actor = _short(p.steps[0].principal) if p.steps else "(none)"
                print(f"    - {p.grid_cell} (actor={actor}): {res.verdict} "
                      f"(method={res.method}, reverted={res.reverted})")
                print(f"        {res.evidence}")   # the WHY — e.g. which link of the chain broke
        verdict = "exploitable" if "exploitable" in verdicts else "not_exploitable"
        row["verdict"] = verdict
        row["ok"] = (verdict == expected)
        if verbose:
            print(f"[verdict] {cell}/{variant}: {verdict} (expected {expected}) -> "
                  f"[{'PASS' if row['ok'] else 'FAIL'}]")
    except Exception as e:  # noqa: BLE001 — one scenario's failure must not abort the pilot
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
    return row


def _print_summary(rows):
    """The mini-pilot headline: system accuracy, false-positive rate, and how often the LLM drove."""
    print("\n" + "=" * 88)
    print("MINI-PILOT SUMMARY")
    print("=" * 88)
    print(f"  {'scenario':<20} {'source':<13} {'agrees':<7} {'fallback':<9} {'verdict':<16} "
          f"{'expected':<16} result")
    print("  " + "-" * 84)
    for r in rows:
        name = f"{r['cell']}/{r['variant']}"
        if r["error"]:
            print(f"  {name:<20} {'ERROR':<13} {'-':<7} {'-':<9} {'-':<16} {r['expected']:<16} {r['error']}")
            continue
        res = "PASS" if r["ok"] else "FAIL"
        agrees = "-" if r["agrees"] is None else str(r["agrees"])
        fb = "-" if r["used_fallback"] is None else str(r["used_fallback"])
        print(f"  {name:<20} {str(r['source']):<13} {agrees:<7} {fb:<9} {str(r['verdict']):<16} "
              f"{r['expected']:<16} {res}")
    print("  " + "-" * 84)

    done = [r for r in rows if not r["error"]]
    passes = sum(1 for r in done if r["ok"])
    negs = [r for r in done if r["variant"] == "lookalike"]
    pos = [r for r in done if r["variant"] == "exploitable"]
    fp = sum(1 for r in negs if r["verdict"] == "exploitable")          # negative wrongly called exploitable
    tp = sum(1 for r in pos if r["verdict"] == "exploitable")           # positive correctly called exploitable
    errs = sum(1 for r in rows if r["error"])
    llm_rows = [r for r in done if r["source"] in ("llm", "deterministic") and r["used_fallback"] is not None]
    llm_drove = sum(1 for r in llm_rows if r["source"] == "llm")
    llm_agreed = sum(1 for r in llm_rows if r["agrees"])
    fallbacks = sum(1 for r in llm_rows if r["used_fallback"])
    llm_errs = sum(1 for r in llm_rows if r["llm_error"])

    print(f"  scenario accuracy        : {passes}/{len(done)} runs correct"
          + (f"  ({errs} errored)" if errs else ""))
    if negs:
        print(f"  false-positive rate      : {fp}/{len(negs)} negatives wrongly called exploitable "
              f"({100*fp/len(negs):.0f}%)   <- the headline metric vs CSPM")
    if pos:
        print(f"  recall (true positives)  : {tp}/{len(pos)} exploitable drifts caught "
              f"({100*tp/len(pos):.0f}%)")
    if llm_rows:
        print(f"  LLM drove the verdict    : {llm_drove}/{len(llm_rows)} runs (rest fell back to deterministic)")
        print(f"  LLM agreed w/ baseline   : {llm_agreed}/{len(llm_rows)} runs")
        print(f"  LLM fallbacks / errors   : {fallbacks} fallback, {llm_errs} model error(s)")
    print("=" * 88)
    print("NOTE: this measures the SYSTEM (Option B = LLM guarded + deterministic net), not Gemma alone.\n"
          "      The deterministic net catches the cell even when the LLM fails, so a high scenario\n"
          "      accuracy with many fallbacks means 'the net held', not 'Gemma is accurate'. Read the\n"
          "      'LLM drove' / 'agreed' / 'fallback' columns for the model's own contribution. Per-proposal\n"
          "      ground-truth scoring of the raw LLM output belongs in the full Phase-1 harness.")


def _build_llm(args):
    if not args.use_llm:
        return None
    from agent.agent2 import llm_client as lc  # lazy: only needs a provider SDK when actually used
    prov = args.llm_provider
    print(f"[llm] routing Agent 2 through {prov} proposer: {args.llm_model} "
          f"(retries={args.llm_retries}, log -> {args.llm_log})")
    if prov == "google":
        return lc.make_google_llm(model=args.llm_model, log_path=args.llm_log, retries=args.llm_retries)
    if prov == "openai-compatible":
        if not args.llm_base_url:
            raise SystemExit("--llm-base-url is required for --llm-provider openai-compatible")
        return lc.make_openai_compatible_llm(model=args.llm_model, base_url=args.llm_base_url,
                                             api_key_env=args.llm_key_env or "OPENAI_API_KEY",
                                             log_path=args.llm_log, retries=args.llm_retries)
    return lc.make_anthropic_llm(model=args.llm_model, log_path=args.llm_log, retries=args.llm_retries)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sandbox-json", required=True, help="path to `terraform output -json sandbox`")
    ap.add_argument("--cell", choices=CELLS, help="single-run mode (omit with --all)")
    ap.add_argument("--variant", choices=VARIANTS, help="required for a single run unless --revert-only")
    ap.add_argument("--all", action="store_true", help="MINI-PILOT: run all ten scenarios")
    ap.add_argument("--trials", type=int, default=1, help="repeat each scenario N times (mini-pilot)")
    ap.add_argument("--use-llm", action="store_true", help="route Agent 2 through the open-weights proposer")
    ap.add_argument("--llm-model", default="gemma-4-31b-it", help="model id (default = Gemma, Google free tier)")
    ap.add_argument("--llm-provider", default="google", choices=("google", "openai-compatible", "anthropic"),
                    help="adapter: google=Gemma free tier; openai-compatible=hosted Llama/DeepSeek; anthropic")
    ap.add_argument("--llm-base-url", default=None, help="base URL (required for --llm-provider openai-compatible)")
    ap.add_argument("--llm-key-env", default=None, help="env var holding the API key (openai-compatible)")
    ap.add_argument("--llm-retries", type=int, default=5, help="transient-error (503/500/429) retry attempts")
    ap.add_argument("--llm-log", default="pilot_llm_log.jsonl", help="prompt/response log for reproducibility")
    ap.add_argument("--region", default=None, help="defaults to the sandbox output's region")
    ap.add_argument("--settle-seconds", type=float, default=30.0,
                    help="pilot-calibrated propagation wait in seconds")
    ap.add_argument("--no-revert", action="store_true", help="leave the drift in place after the run")
    ap.add_argument("--revert-only", action="store_true", help="just restore the baseline for --cell and exit")
    args = ap.parse_args()

    sandbox = config.load_sandbox(args.sandbox_json)
    region = args.region or sandbox.get("region") or config.region()
    prefix = sandbox["prefix"]
    aws = AwsClients(region)
    session = botocore.session.get_session()
    # ExternalId is only used by Cell 2's trust statements; load defensively so other cells don't need it.
    try:
        external_id = config.external_id_secret()
    except Exception:  # noqa: BLE001
        external_id = ""
    harness = DriftHarness(sandbox, aws, external_id, settle_seconds=args.settle_seconds)

    print(f"account {sandbox['account_id']}  region {region}  prefix {prefix}")

    if args.revert_only:
        if not args.cell:
            ap.error("--revert-only needs --cell")
        harness.revert(args.cell)
        print(f"[revert-only] {args.cell} restored to baseline.")
        return 0

    do_revert = not args.no_revert

    # ---- MINI-PILOT: all ten scenarios (optionally repeated) ----
    if args.all:
        if not external_id:
            print("[warn] DRIFT_EXTERNAL_ID is not set — cell2 runs will error (set it to include cell2).",
                  file=_sys.stderr)
        llm = _build_llm(args)
        rows = []
        for t in range(1, args.trials + 1):
            if args.trials > 1:
                print(f"\n########## trial {t}/{args.trials} ##########")
            for cell in CELLS:
                for variant in VARIANTS:
                    rows.append(run_one(cell, variant, harness=harness, aws=aws, session=session,
                                        region=region, prefix=prefix, settle=args.settle_seconds,
                                        llm=llm, do_revert=do_revert))
        _print_summary(rows)
        return 1 if any((r["error"] or not r["ok"]) for r in rows) else 0

    # ---- single run (one cell/variant) ----
    if not args.cell or not args.variant:
        ap.error("single-run mode needs --cell and --variant (or use --all, or --revert-only)")
    llm = _build_llm(args)
    row = run_one(args.cell, args.variant, harness=harness, aws=aws, session=session, region=region,
                  prefix=prefix, settle=args.settle_seconds, llm=llm, do_revert=do_revert)
    if do_revert:
        print(f"[safety] {args.cell} reverted to baseline.")
    return 0 if (row["ok"] and not row["error"]) else 1


if __name__ == "__main__":
    _sys.exit(main())
