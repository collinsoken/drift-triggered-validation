"""run_live_race.py — Phase 2 LIVE reconciliation race (scheduled tofu plan->apply defender). On the SANDBOX.

For each exploitable scenario it measures the DEFENDER's real revert-complete time at a given reconciliation
interval, so the analytical model (race_model.py) can be validated against real reverts:

  t0 = inject the drift (harness.fire)
  wait a random injection offset in [0, interval)      # attacker lands at a random point in the cycle
  scheduled reconciler: every `interval`, run `tofu apply -auto-approve` (reverts drift) on a bg thread
  referee (enforcement): poll "can the attacker still act?" until it flips to denied
  -> revert-complete = that flip time, measured from t0

Race only on the FIVE EXPLOITABLE variants (a non-exploit has nothing to revert-race). The
framework's time-to-validated-proof comes from Phase 1 (pass --framework for a quick win-rate).

HONEST SCOPE: this is OUR scheduled plan->apply loop, a faithful abstraction of the scheduled-reconciler
family — NOT a specific GitOps controller product. The referee ships as CANDIDATE (referee.py): spot-check
cell-2's trust simulation and cell-4's canary key on the first run.

Prereqs (sandbox): terraform/opentofu on PATH, the repo's terraform dir applied, AWS creds, DRIFT_EXTERNAL_ID.
Examples:
    python verification/run_live_race.py --sandbox-json sandbox.json --tf-dir ./terraform \
        --cell cell2 --interval 120 --trials 10
    python verification/run_live_race.py --sandbox-json sandbox.json --tf-dir ./terraform \
        --all --interval 300 --trials 20 --framework pilot_results.jsonl
"""
from __future__ import annotations

import argparse
import json
import os as _os
import random
import subprocess
import sys as _sys
import threading
import time
from datetime import datetime, timezone
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

from agent import config
from agent.agent3.aws import AwsClients
from agent.phase2.live_defender import ScheduledReconciler, detect_revert, injection_offset
from agent.phase2 import referee as rf
from agent.phase2.race_model import load_framework_times, RECONCILER_BLIND_CELLS
from harness.drift_harness import DriftHarness

CELLS = ("cell1", "cell2", "cell3", "cell4", "cell5")


def _append_jsonl(path, obj):
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(obj, default=str) + "\n")
    except OSError:
        pass


def _make_apply_fn(tf_bin, tf_dir, errors, timeout):
    """A revert action = `<tf_bin> apply -auto-approve` in tf_dir. Records (does not raise) failures so the
    reconciler keeps trying on its next tick, as a real controller would."""
    def _apply():
        try:
            p = subprocess.run([tf_bin, "apply", "-auto-approve", "-input=false"], cwd=tf_dir,
                               capture_output=True, text=True, timeout=timeout)
            if p.returncode != 0:
                errors.append(f"{tf_bin} apply rc={p.returncode}: {p.stderr[-300:]}")
        except Exception as e:  # noqa: BLE001
            errors.append(f"{type(e).__name__}: {e}")
    return _apply


def run_one(cell, *, harness, aws, sandbox, region, interval, poll_interval, max_wait, tf_bin, tf_dir,
            canary_key, apply_timeout, rng, do_revert, results_log=None, trial=1, verbose=True):
    """One race trial for an exploitable scenario: inject, run the scheduled reconciler, time the revert."""
    # cell5 (any reconciliation blind-spot cell): a scheduled `terraform apply` cannot revert its
    # out-of-band drift, so there is no race — record it immediately (no inject, no max_wait burn).
    if cell in RECONCILER_BLIND_CELLS:
        if verbose:
            print(f"[race] {cell}: reconciliation BLIND SPOT — terraform apply cannot revert this drift "
                  f"(out-of-band IAM grant); framework wins unconditionally. Not raced.")
        record = {"ts": datetime.now(timezone.utc).isoformat(), "trial": trial, "system": "live_race",
                  "cell": cell, "interval_s": interval, "blind_spot": True,
                  "note": "defender_cannot_revert", "revert_complete_s": None, "error": None}
        _append_jsonl(results_log, record)
        return {"cell": cell, "interval_s": interval, "injection_offset_s": None,
                "revert_complete_s": None, "apply_durations": None, "error": None,
                "blind_spot": True, "record": record}
    row = {"cell": cell, "interval_s": interval, "injection_offset_s": None,
           "revert_complete_s": None, "apply_durations": None, "error": None}
    errors: list = []
    stop = threading.Event()
    recon_thread = None
    try:
        harness.fire(cell, "exploitable")
        t0 = time.monotonic()
        offset = injection_offset(interval, rng)
        row["injection_offset_s"] = offset
        access_fn = rf.make_access_fn(cell, aws, sandbox, region=region, canary_key=canary_key)
        apply_fn = _make_apply_fn(tf_bin, tf_dir, errors, apply_timeout)
        recon = ScheduledReconciler(interval=interval, apply_fn=apply_fn)

        def _run_recon():
            # first apply lands at `offset` (the residual to the next poll tick), then every interval.
            # stop_event makes the wait interruptible so this thread dies the instant the trial ends and
            # never fires a `terraform apply` into the next trial (state-lock clash).
            recon.run(stop_fn=stop.is_set, max_ticks=10, first_delay=offset, stop_event=stop)
        recon_thread = threading.Thread(target=_run_recon, daemon=True)
        recon_thread.start()

        rc = detect_revert(access_fn, t0=t0, poll_interval=poll_interval, max_wait=max_wait)
        row["revert_complete_s"] = rc
        row["apply_durations"] = list(recon.apply_durations)
        if errors:
            row["error"] = errors[0]
        if verbose:
            rcs = f"{rc:.1f}s" if rc is not None else "none (>max_wait)"
            print(f"[race] {cell} interval={interval}s offset={offset:.1f}s -> revert-complete {rcs}"
                  + (f"  [apply-error: {errors[0]}]" if errors else ""))
    except Exception as e:  # noqa: BLE001
        row["error"] = f"{type(e).__name__}: {e}"
        if verbose:
            print(f"[error] {cell}: {row['error']}", file=_sys.stderr)
    finally:
        stop.set()
        if recon_thread is not None:
            recon_thread.join(timeout=5)
        if do_revert:
            try:
                harness.revert(cell)
            except Exception as e:  # noqa: BLE001
                print(f"[safety] COULD NOT auto-revert {cell}: {e}", file=_sys.stderr)
    record = {"ts": datetime.now(timezone.utc).isoformat(), "trial": trial, "system": "live_race",
              **row}
    _append_jsonl(results_log, record)
    row["record"] = record
    return row


def _summary(rows, framework_path=None):
    import statistics as st
    print("\n" + "=" * 86)
    print("LIVE RECONCILIATION RACE — measured defender revert-complete times (from t0 = injection)")
    print("=" * 86)
    fw_times = None
    if framework_path and _os.path.exists(framework_path):
        with open(framework_path) as fh:
            fw_times = load_framework_times([json.loads(x) for x in fh if x.strip()])
    for cell in CELLS:
        if cell in RECONCILER_BLIND_CELLS and any(r["cell"] == cell for r in rows):
            print(f"  {cell}: reconciliation BLIND SPOT — terraform apply cannot revert the drift; "
                  f"framework wins unconditionally (not raced).")
            continue
        reverts = [r["revert_complete_s"] for r in rows
                   if r["cell"] == cell and isinstance(r.get("revert_complete_s"), (int, float))]
        if not reverts:
            continue
        line = (f"  {cell}: n={len(reverts)}  revert-complete median {st.median(reverts):.1f}s  "
                f"min {min(reverts):.1f}s  max {max(reverts):.1f}s")
        if fw_times:
            # win-rate = mean over measured reverts of P(a framework proof beats that revert)
            wins = sum(sum(1 for t in fw_times if t < r) / len(fw_times) for r in reverts) / len(reverts)
            line += f"   framework win-rate ~{100*wins:.0f}%"
        print(line)
    errs = [r for r in rows if r.get("error")]
    if errs:
        print(f"  [{len(errs)} trial(s) had errors — see the results log]")
    print("=" * 86)
    if fw_times is None:
        print("Pass --framework pilot_results.jsonl to print a quick framework win-rate per cell.")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sandbox-json", required=True)
    ap.add_argument("--tf-dir", required=True, help="the terraform/opentofu config dir (has the .tf files + state)")
    ap.add_argument("--tf-bin", default="terraform", help="terraform or tofu (whichever built the sandbox)")
    ap.add_argument("--cell", choices=CELLS, help="single cell (omit with --all)")
    ap.add_argument("--all", action="store_true", help="all five exploitable scenarios")
    ap.add_argument("--interval", type=float, required=True, help="reconciliation interval in seconds")
    ap.add_argument("--trials", type=int, default=10, help="trials per cell (random injection phase each)")
    ap.add_argument("--poll-interval", type=float, default=2.0, help="referee poll cadence (s)")
    ap.add_argument("--max-wait", type=float, default=1800.0, help="give up waiting for a revert after this (s)")
    ap.add_argument("--apply-timeout", type=float, default=600.0, help="per `tofu apply` timeout (s)")
    ap.add_argument("--canary-key", default=rf.DEFAULT_CANARY_KEY, help="cell-4 anonymous-read probe object key")
    ap.add_argument("--framework", default=None, help="pilot_results.jsonl for a quick win-rate")
    ap.add_argument("--results-log", default="race_results.jsonl")
    ap.add_argument("--region", default=None)
    ap.add_argument("--settle-seconds", type=float, default=10.0)
    ap.add_argument("--seed", type=int, default=0, help="injection-phase RNG seed (for a reproducible run)")
    ap.add_argument("--no-revert", action="store_true")
    args = ap.parse_args()

    sandbox = config.load_sandbox(args.sandbox_json)
    region = args.region or sandbox.get("region") or config.region()
    aws = AwsClients(region)
    try:
        external_id = config.external_id_secret()
    except Exception:  # noqa: BLE001
        external_id = ""
    harness = DriftHarness(sandbox, aws, external_id, settle_seconds=args.settle_seconds)
    rng = random.Random(args.seed)
    print(f"account {sandbox['account_id']}  region {region}  (LIVE RACE; tf-bin={args.tf_bin}; "
          f"referee={rf.REFEREE_STATUS})")
    if not _os.path.isdir(args.tf_dir):
        print(f"[error] --tf-dir not found: {args.tf_dir}", file=_sys.stderr)
        return 2

    cells = CELLS if args.all else ([args.cell] if args.cell else None)
    if not cells:
        ap.error("need --cell or --all")
    do_revert = not args.no_revert
    rows = []
    for t in range(1, args.trials + 1):
        for cell in cells:
            rows.append(run_one(cell, harness=harness, aws=aws, sandbox=sandbox, region=region,
                                interval=args.interval, poll_interval=args.poll_interval,
                                max_wait=args.max_wait, tf_bin=args.tf_bin, tf_dir=args.tf_dir,
                                canary_key=args.canary_key, apply_timeout=args.apply_timeout, rng=rng,
                                do_revert=do_revert, results_log=args.results_log, trial=t))
    _summary(rows, framework_path=args.framework)
    print(f"[logs] per-trial revert measurements -> {args.results_log}")
    return 1 if any(r.get("error") for r in rows) else 0


if __name__ == "__main__":
    _sys.exit(main())
