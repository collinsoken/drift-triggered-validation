"""run_prowler_live.py — the Prowler CSPM baseline live driver (Experiment 2). Runs on the SANDBOX.

For each scenario: inject the drift (same harness, same settle as the framework/control) -> run a scoped
Prowler scan of the account -> map its OCSF findings to a per-scenario verdict (flagged = 'exploitable')
-> score vs ground truth -> revert. Prowler flags violations but can't prove exploitability, so its
false-positive rate on the lookalikes (vs the framework's 0/25) is the headline, and cell 5 is a reported
blind spot (no cross-service-chain check). See agent/baselines/prowler.py.

HONESTY GATE: by default the driver first runs `prowler --list-checks` and confirms every mapped check id
exists in THIS Prowler version (validate_mapping). If any id is stale/renamed it refuses to score and
prints what to fix — so a wrong hand-written id never silently makes Prowler "miss" a drift. Override with
--skip-mapping-check only for a dry run.

Prerequisites (on the sandbox):
    pip install prowler          # the CSPM tool (v5)
    terraform apply ; terraform output -json sandbox > sandbox.json
    export DRIFT_EXTERNAL_ID="<same as TF_VAR_external_id_secret>"      # cell2
    # AWS creds via the standard chain (Prowler + the harness both use it).

Examples (from the drift-agent/ repo root):
    python verification/run_prowler_live.py --sandbox-json sandbox.json --validate-mapping   # just check ids
    python verification/run_prowler_live.py --sandbox-json sandbox.json --all
    python verification/run_prowler_live.py --sandbox-json sandbox.json --all --framework pilot_results.jsonl
"""
from __future__ import annotations

import argparse
import json
import os as _os
import sys as _sys
import tempfile
from datetime import datetime, timezone
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))  # repo root on path

from agent import config
from agent.agent3.aws import AwsClients
from agent.baselines import prowler as pw
from harness.drift_harness import DriftHarness
from verification.score_prowler import summarize as _pw_summarize, summary_lines as _pw_lines
from verification.score_control import framework_fp as _framework_fp, _pct as _pct, _load as _load_jsonl

EXPECTED = {"exploitable": "exploitable", "lookalike": "not_exploitable"}
CELLS = ("cell1", "cell2", "cell3", "cell4", "cell5")
VARIANTS = ("exploitable", "lookalike")


def _append_jsonl(path, obj):
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(obj, default=str) + "\n")
    except OSError:
        pass


def run_one(cell, variant, *, harness, out_root, services, region, settle, tolerant, do_revert,
            results_log=None, trial=1, verbose=True, debug_findings=False):
    """Fire one scenario, run a scoped Prowler scan, map it to a verdict, return a row; revert in finally."""
    expected = EXPECTED[variant]
    row = {"cell": cell, "variant": variant, "expected": expected, "verdict": None, "ok": None,
           "flagged": None, "n_findings": None, "error": None}
    drifted_arns: list[str] = []
    try:
        drift_event = harness.fire(cell, variant)
        drifted_arns = [c.arn for c in drift_event.changed_resources]
        if verbose:
            print(f"\n[harness] {cell}/{variant} injected; settled {settle}s; drifted={drifted_arns}")
        mapped = sorted({c for ids in pw.CELL_TO_PROWLER_CHECKS.values() for c in ids})
        with tempfile.TemporaryDirectory(prefix=f"prowler_{cell}_{variant}_", dir=out_root) as scan_dir:
            findings = pw.run_prowler(scan_dir, services=services, region=region, checks=mapped)
        verdict = pw.prowler_verdict(cell, drifted_arns, findings, tolerant=tolerant)
        if debug_findings:
            mapped = set(pw.CELL_TO_PROWLER_CHECKS.get(cell, []))
            relevant = [f for f in findings if f.check_id in mapped]
            print(f"[debug] {cell}/{variant}: {len(findings)} total findings; mapped checks = "
                  f"{sorted(mapped) or '[] (blind spot — no applicable check)'}")
            for f in relevant:
                m = pw.resource_matches(f.resource_uids, drifted_arns, tolerant=tolerant)
                print(f"[debug]    {f.check_id}: status={f.status_code} matches_drift={m} "
                      f"res={list(f.resource_uids)[:2]}")
            if mapped and not relevant:
                print("[debug]    (none of the mapped checks produced a finding — check not emitted)")
        row["verdict"] = verdict
        row["flagged"] = (verdict == "exploitable")
        row["n_findings"] = len(findings)
        row["ok"] = (verdict == expected)
        if verbose:
            mark = "PASS" if row["ok"] else "FAIL"
            note = "  [blind-spot]" if (cell in pw.BLIND_SPOT_CELLS and variant == "exploitable"
                                        and verdict == "not_exploitable") else ""
            print(f"[prowler] verdict={verdict} (expected {expected}) findings={row['n_findings']} "
                  f"-> [{mark}]{note}")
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
        "ts": datetime.now(timezone.utc).isoformat(), "trial": trial, "system": "prowler_cspm",
        "cell": cell, "variant": variant, "expected": expected,
        "verdict": row["verdict"], "ok": row["ok"], "flagged": row["flagged"],
        "n_findings": row["n_findings"], "drifted_arns": drifted_arns, "error": row["error"],
    }
    _append_jsonl(results_log, record)
    row["record"] = record
    return row




def _check_mapping(services, verbose=True):
    """Confirm every mapped check id exists in the installed Prowler. Returns the missing list ([]=ok)."""
    installed = pw.list_installed_checks(services)
    missing = pw.validate_mapping(installed)
    if verbose:
        print(f"[mapping] installed checks in {services}: {len(installed)}; "
              f"mapped-and-missing: {len(missing)}")
        if missing:
            print("[mapping] these mapped ids are NOT in this Prowler version — fix "
                  "CELL_TO_PROWLER_CHECKS before scoring:")
            for m in missing:
                print(f"            - {m}")
    return missing


def _print_summary(rows, framework_path=None):
    records = [r["record"] for r in rows if r.get("record")]
    summ = _pw_summarize(records)
    print("\n" + "=" * 90)
    print("PROWLER (CSPM) BASELINE SUMMARY")
    print("=" * 90)
    for line in _pw_lines(summ):
        print(line)
    if framework_path and _os.path.exists(framework_path):
        fw = _framework_fp(_load_jsonl(framework_path))
        print("  " + "-" * 84)
        print("  EXPERIMENT 2 — false positives, CSPM vs framework:")
        print(f"    Prowler (CSPM)   : {summ['false_positives']}/{summ['negatives']} ({_pct(summ['fp_rate'])})")
        print(f"    framework        : {fw['false_positives']}/{fw['negatives']} ({_pct(fw['fp_rate'])})")
    print("=" * 90)
    print("Full per-run categories: verification/score_prowler.py <results-jsonl> [--framework <pilot>].")
    return summ


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sandbox-json", required=True, help="path to `terraform output -json sandbox`")
    ap.add_argument("--cell", choices=CELLS, help="single-run mode (omit with --all)")
    ap.add_argument("--variant", choices=VARIANTS, help="required for a single run unless --revert-only")
    ap.add_argument("--all", action="store_true", help="run all ten scenarios")
    ap.add_argument("--trials", type=int, default=1, help="repeat each scenario N times (Prowler is deterministic; N=1-3)")
    ap.add_argument("--services", nargs="+", default=list(pw.PROWLER_SERVICES),
                    help="Prowler services to scope the scan to (default: iam s3 lambda)")
    ap.add_argument("--match", choices=("tolerant", "strict"), default="tolerant",
                    help="resource-ARN match of a finding to the drift (tolerant absorbs ARN-granularity; "
                         "strict = exact ARN). Confirm Prowler's granularity on the first live run.")
    ap.add_argument("--out-root", default=".", help="parent dir for per-scan temp output dirs")
    ap.add_argument("--results-log", default="prowler_results.jsonl", help="durable per-run record")
    ap.add_argument("--framework", default=None, help="optional pilot_results.jsonl for an FP side-by-side")
    ap.add_argument("--region", default=None)
    ap.add_argument("--settle-seconds", type=float, default=10.0,
                    help="pilot-calibrated fixed settle wait (seconds); same value the framework run uses")
    ap.add_argument("--validate-mapping", action="store_true",
                    help="only confirm the mapping ids against the installed Prowler, then exit")
    ap.add_argument("--skip-mapping-check", action="store_true",
                    help="DRY-RUN ONLY: skip the installed-check validation (may score with stale ids)")
    ap.add_argument("--debug-findings", action="store_true",
                    help="per run, print the mapped checks' status on the drifted resource (shows exactly "
                         "why each cell was flagged or missed)")
    ap.add_argument("--no-revert", action="store_true")
    ap.add_argument("--revert-only", action="store_true", help="just restore the baseline for --cell and exit")
    args = ap.parse_args()

    sandbox = config.load_sandbox(args.sandbox_json)
    region = args.region or sandbox.get("region") or config.region()
    aws = AwsClients(region)
    try:
        external_id = config.external_id_secret()
    except Exception:  # noqa: BLE001
        external_id = ""
    harness = DriftHarness(sandbox, aws, external_id, settle_seconds=args.settle_seconds)
    print(f"account {sandbox['account_id']}  region {region}  (PROWLER CSPM baseline; "
          f"mapping={pw.MAPPING_STATUS})")

    if args.validate_mapping:
        missing = _check_mapping(args.services)
        return 1 if missing else 0

    if args.revert_only:
        if not args.cell:
            ap.error("--revert-only needs --cell")
        harness.revert(args.cell)
        print(f"[revert-only] {args.cell} restored to baseline.")
        return 0

    # Honesty gate: don't score with a mapping this Prowler version doesn't recognise.
    if not args.skip_mapping_check:
        missing = _check_mapping(args.services)
        if missing:
            print("[mapping] refusing to score with an unverified mapping. Fix the ids above (or re-run "
                  "with --skip-mapping-check for a dry run).", file=_sys.stderr)
            return 2
        print("[mapping] all mapped check ids confirmed against the installed Prowler.")

    tolerant = (args.match == "tolerant")
    do_revert = not args.no_revert

    if args.all:
        if not external_id:
            print("[warn] DRIFT_EXTERNAL_ID not set — cell2 runs will error.", file=_sys.stderr)
        rows = []
        for t in range(1, args.trials + 1):
            if args.trials > 1:
                print(f"\n########## trial {t}/{args.trials} ##########")
            for cell in CELLS:
                for variant in VARIANTS:
                    rows.append(run_one(cell, variant, harness=harness, out_root=args.out_root,
                                        services=args.services, region=region, settle=args.settle_seconds,
                                        tolerant=tolerant, do_revert=do_revert,
                                        results_log=args.results_log, trial=t, debug_findings=args.debug_findings))
        _print_summary(rows, framework_path=args.framework)
        print(f"[logs] per-run results -> {args.results_log}")
        return 1 if any((r["error"] or not r["ok"]) for r in rows) else 0

    if not args.cell or not args.variant:
        ap.error("single-run mode needs --cell and --variant (or --all, or --revert-only)")
    row = run_one(args.cell, args.variant, harness=harness, out_root=args.out_root, services=args.services,
                  region=region, settle=args.settle_seconds, tolerant=tolerant, do_revert=do_revert,
                  results_log=args.results_log, trial=1, debug_findings=args.debug_findings)
    if do_revert:
        print(f"[safety] {args.cell} reverted to baseline.")
    return 0 if (row["ok"] and not row["error"]) else 1


if __name__ == "__main__":
    _sys.exit(main())
