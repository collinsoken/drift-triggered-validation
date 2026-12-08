"""race_model.py — Phase 2, the reconciliation-race analytical model.

Usage (the framework results file is POSITIONAL; --apply-seconds is REQUIRED):
    python agent/phase2/race_model.py framework_results.jsonl --apply-seconds 11 \
        --apply-samples-jsonl race_results.jsonl
See CLAUDE.md / --help for the full flag set.

WHAT THIS COMPUTES
Phase 2 asks: is the framework fast enough to produce validated proof of an exploit BEFORE an automated
GitOps reconciliation loop reverts the drift? This models that race as a function of the defender's
reconciliation **interval** (how often it reconciles).

THE CLOCKS (t = 0 = drift injection, the shared MEASUREMENT ORIGIN — not a shared start of work)
  * Framework: EVENT-TRIGGERED, so it actually starts working at t=0 and wins at its
    **time-to-validated-proof** `t` (recon + enumerate + validate, including the settle window).
  * Defender: a scheduled `plan -> apply` reconciler is a SLEEP -> WAKE -> reconcile loop. It is NOT
    watching the cloud during the interval — between ticks it is ASLEEP. At t=0 the loop is mid-sleep; it
    does nothing until its next scheduled wake, and only then reverts. Its revert completes at
    **(residual r) + (apply-duration a)**, where r = the sleep REMAINING = time from injection to the next
    wake. The attacker lands at a uniformly-random point in the sleep interval (it does not know the
    schedule), so r ~ Uniform[0, interval]. Intuitively: drift injected EARLY in the sleep (large r) ->
    the reconciler reverts late -> framework tends to WIN; injected LATE (small r, just before a wake) ->
    reverts almost immediately -> framework tends to LOSE. The residual r is the only thing the defender
    contributes besides the apply; it is sleep, not active checking.

WIN PROBABILITY — the injection phase is integrated EXACTLY (no Monte-Carlo needed)
For one framework time `t`, apply-duration `a`, interval `I`, the framework wins iff `t < r + a` with
r ~ U[0, I]:  P(win | t) = P(r > t - a) = clamp((I - (t - a)) / I, 0, 1).
  * t - a <= 0  -> proof lands before the defender could even finish an apply -> win prob 1.
  * t - a >= I  -> the defender reverts within one interval no matter where injection landed -> 0.
The win-rate at interval I = the mean of P(win | t) over the framework's time-to-proof sample. Confidence
intervals come from BOOTSTRAPPING the finite framework-time sample (the N real runs) — that is the only
sampling uncertainty unless apply-duration samples are also supplied (see win_rate_ci).

TWO HONESTY CAVEATS
  1. Feed it **contention-controlled** time-to-proof. A benchmark-contention tail (runs slowed by other
     load) is a measurement artifact, not the framework's intrinsic latency; raw times would push the
     curve pessimistically, so that must be controlled before the model is run on real data.
  2. Race on **true-positive exploitable paths only** — a false positive "winning" exploited nothing.
     `load_framework_times` filters to variant==exploitable AND scenario_verdict==exploitable.

The apply-duration `a` is a PARAMETER **measured on the real reconciler**
(`live_defender.measure_apply_duration` times one real apply revert); it is never invented here. The
defender is realised as our own scheduled `plan -> apply` loop (not a GitOps controller). This analytical
model is primary — it gives the whole curve, including the near-continuous extreme a real plan/apply loop
cannot physically occupy; the live runs validate its two inputs (the apply-duration `a` and the uniform
spread of the residual `r`) rather than estimating the win-rate directly.
"""
from __future__ import annotations

import argparse
import json
import os as _os
import random
import statistics as _stats
import sys as _sys
from dataclasses import dataclass
from typing import Optional, Sequence

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))))

# Cells whose drift a scheduled `terraform apply` reconciler CANNOT revert, so there is no race and the
# framework wins unconditionally (reported as a finding, not raced). cell5's decisive drift is an
# out-of-band inline IAM policy on the exec role plus no Terraform-managed bucket policy; `terraform apply`
# reverts only managed-attribute drift and does not prune out-of-band inline policies. This is the Phase-2
# twin of cell5 being a CSPM blind spot in Prowler — a dual blind spot for both baselines.
RECONCILER_BLIND_CELLS = frozenset({"cell5"})


def win_probability(t: float, interval: float, apply_seconds: float) -> float:
    """P(framework wins | its time-to-proof is t), with the injection phase integrated exactly over
    r ~ U[0, interval] (r = the reconciler's sleep remaining = time from injection to its next wake).
    Framework wins iff t < r + apply, so P(win|t) = P(r > t - apply) = clamp((interval - (t - apply)) /
    interval, 0, 1). Note it RISES with the interval: a lazier (longer-sleeping) reconciler is easier to beat."""
    if interval <= 0:
        raise ValueError("interval must be > 0")
    frac = (interval - (t - apply_seconds)) / interval
    return 0.0 if frac < 0 else (1.0 if frac > 1 else frac)


def win_rate(framework_times: Sequence[float], interval: float, apply_seconds: float) -> float:
    """Mean win probability over the framework's time-to-proof sample at a given interval."""
    if not framework_times:
        raise ValueError("no framework times given")
    return sum(win_probability(t, interval, apply_seconds) for t in framework_times) / len(framework_times)


def win_rate_ci(framework_times: Sequence[float], interval: float, apply_seconds: float, *,
                apply_samples: Optional[Sequence[float]] = None,
                boot: int = 2000, alpha: float = 0.05, rng: Optional[random.Random] = None) -> tuple:
    """(win_rate, ci_low, ci_high) via a percentile BOOTSTRAP.

    Default (apply_samples=None): resample ONLY the framework-time sample; apply held fixed at apply_seconds;
      the injection phase is integrated, not sampled. The band then reflects ONE source of sampling
      uncertainty (the finite N framework times) — a WITHIN-MODEL interval.

    apply_samples given: ALSO propagate the measured apply-duration's uncertainty. Each pass adds the
      bootstrap deviation of the apply-sample mean to apply_seconds — zero-mean, so the POINT curve is
      unchanged, but the band widens by the apply standard error. Pass the live-measured EFFECTIVE latencies
      from `load_apply_samples` (revert-complete − offset, incl. IAM/STS propagation). The band is then a
      two-input sampling interval (times + apply). Seeded rng => reproducible. Note: this propagates the
      apply *estimate's* uncertainty while treating apply as a single pooled parameter on purpose (a
      per-cell apply would instead capture its bimodality, e.g. cell2's slower STS revert)."""
    rng = rng or random.Random(0)
    point = win_rate(framework_times, interval, apply_seconds)
    n = len(framework_times)
    if n < 2:
        return (point, point, point)
    m = len(apply_samples) if apply_samples else 0
    base_a = (sum(apply_samples) / m) if m else 0.0
    rates = []
    for _ in range(boot):
        sample = [framework_times[rng.randrange(n)] for _ in range(n)]
        if m:
            a = apply_seconds + (sum(apply_samples[rng.randrange(m)] for _ in range(m)) / m - base_a)
        else:
            a = apply_seconds
        rates.append(win_rate(sample, interval, a))
    rates.sort()
    lo = rates[int((alpha / 2) * (boot - 1))]
    hi = rates[int((1 - alpha / 2) * (boot - 1))]
    return (point, lo, hi)


@dataclass
class CurvePoint:
    interval_s: float
    win_rate: float
    ci_low: float
    ci_high: float


def win_rate_curve(framework_times: Sequence[float], intervals: Sequence[float], apply_seconds: float, *,
                   apply_samples: Optional[Sequence[float]] = None,
                   boot: int = 2000, alpha: float = 0.05,
                   seed: int = 0) -> list[CurvePoint]:
    """The win-rate-vs-interval curve with bootstrap CIs. One shared seeded rng => reproducible curve.
    Pass `apply_samples` to also propagate the measured apply-duration uncertainty into the band."""
    rng = random.Random(seed)
    out = []
    for I in intervals:
        r, lo, hi = win_rate_ci(framework_times, I, apply_seconds, apply_samples=apply_samples,
                                boot=boot, alpha=alpha, rng=rng)
        out.append(CurvePoint(interval_s=float(I), win_rate=r, ci_low=lo, ci_high=hi))
    return out


def declared_threshold(curve: Sequence[CurvePoint], bar: float = 0.95) -> Optional[float]:
    """The declared cut-off: the SMALLEST interval at which win-rate >= bar while every
    larger interval in the curve also stays >= bar — i.e. the interval below which the framework starts
    losing. Returns None if the curve never reaches the bar. Assumes `curve` is sorted by interval."""
    pts = sorted(curve, key=lambda p: p.interval_s)
    threshold = None
    for p in reversed(pts):                       # walk from the slow (easy) end down
        if p.win_rate >= bar:
            threshold = p.interval_s
        else:
            break
    return threshold


# ---------------------------------------------------------------------------
# Load framework time-to-proof from a results JSONL (TRUE POSITIVES only)
# ---------------------------------------------------------------------------
def load_framework_times(records: Sequence[dict], *, cell: Optional[str] = None) -> list[float]:
    """Pull time-to-validated-proof (seconds) for the race: exploitable scenarios the framework correctly
    called exploitable (true positives), with a numeric drift_to_proof_seconds. Optionally one cell."""
    out = []
    for r in records:
        if r.get("variant") != "exploitable" or r.get("scenario_verdict") != "exploitable":
            continue
        if cell is not None and r.get("cell") != cell:
            continue
        t = r.get("drift_to_proof_seconds")
        if isinstance(t, (int, float)):
            out.append(float(t))
    return out


def load_apply_samples(race_records: Sequence[dict], *, cells: Optional[frozenset] = None) -> list[float]:
    """The measured apply-duration DISTRIBUTION to propagate into the CI: per-trial EFFECTIVE revert latency
    a = revert_complete_s - injection_offset_s from live-race rows — i.e. what actually gets added to the
    residual to make revert-complete (apply wall-time + IAM/STS propagation). Excludes blind-spot / None rows
    (cell5 never reverts); optionally restrict to `cells`. This is what `win_rate_ci(apply_samples=...)` wants."""
    out = []
    for r in race_records:
        rc = r.get("revert_complete_s")
        off = r.get("injection_offset_s")
        if isinstance(rc, (int, float)) and isinstance(off, (int, float)):
            if cells is not None and r.get("cell") not in cells:
                continue
            out.append(float(rc) - float(off))
    return out


def _fmt(p: CurvePoint) -> str:
    """Format one curve point as a human-readable report line (interval, win-rate, 95% CI)."""
    return (f"  {p.interval_s/60:>6.1f} min ({p.interval_s:>6.0f}s)   "
            f"win-rate {100*p.win_rate:5.1f}%   95% CI [{100*p.ci_low:4.1f}, {100*p.ci_high:4.1f}]")


def main() -> int:
    """CLI entry point: load the framework results, optionally load apply-duration samples, print the
    win-rate-vs-interval curve with bootstrap CIs and the declared threshold (optionally per cell).
    Returns a process exit code (0 ok; 1 no usable data; 2 a named file is missing)."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("results_jsonl", help="run_agent4_live results JSONL (use CONTENTION-CONTROLLED times)")
    ap.add_argument("--apply-seconds", type=float, required=True,
                    help="defender apply-duration — MEASURED on the real scheduled reconciler (IAM/S3 revert); not invented")
    ap.add_argument("--apply-samples-jsonl", nargs="*", default=None,
                    help="live-race result file(s): propagate the measured apply-duration uncertainty into the CI "
                         "(effective latency = revert_complete - injection_offset). Omit => apply held fixed (within-model band).")
    ap.add_argument("--intervals", type=float, nargs="+",
                    default=[30, 60, 120, 300, 600, 900, 1800],
                    help="reconciliation intervals in seconds (default 0.5–30 min)")
    ap.add_argument("--bar", type=float, default=0.95, help="declared-threshold win-rate bar")
    ap.add_argument("--per-cell", action="store_true", help="also break the curve down per exploitable cell")
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args()
    if not _os.path.exists(args.results_jsonl):
        print(f"no such file: {args.results_jsonl}", file=_sys.stderr)
        return 2
    with open(args.results_jsonl) as fh:
        records = [json.loads(line) for line in fh if line.strip()]

    times = load_framework_times(records)
    if not times:
        print("no true-positive exploitable time-to-proof found in results", file=_sys.stderr)
        return 1
    apply_samples = None
    if args.apply_samples_jsonl:
        arecs = []
        for pth in args.apply_samples_jsonl:
            if not _os.path.exists(pth):
                print(f"no such apply-samples file: {pth}", file=_sys.stderr)
                return 2
            with open(pth) as fh:
                arecs += [json.loads(line) for line in fh if line.strip()]
        apply_samples = load_apply_samples(arecs)
        if not apply_samples:
            print("no apply samples found in --apply-samples-jsonl files", file=_sys.stderr)
            return 1
    print("=" * 78)
    print(f"PHASE-2 RECONCILIATION RACE (analytical model)   apply-duration = {args.apply_seconds:.1f}s")
    print(f"framework time-to-proof (TP exploitable): n={len(times)}  "
          f"median {_stats.median(times):.1f}s  min {min(times):.1f}s  max {max(times):.1f}s")
    if apply_samples:
        print(f"CI propagates apply-duration uncertainty: n_apply={len(apply_samples)}  "
              f"mean {_stats.mean(apply_samples):.2f}s  sd {_stats.pstdev(apply_samples):.2f}s")
    else:
        print("CI = within-model (apply held fixed; the framework-time sample is the only resampled input)")
    print("  (reminder: feed CONTENTION-CONTROLLED times — a benchmark-contention tail is an artifact)")
    print("-" * 78)
    curve = win_rate_curve(times, args.intervals, args.apply_seconds, apply_samples=apply_samples, seed=args.seed)
    for p in curve:
        print(_fmt(p))
    thr = declared_threshold(curve, args.bar)
    print("-" * 78)
    if thr is None:
        print(f"declared threshold (win-rate >= {100*args.bar:.0f}%): NOT reached within the tested intervals")
    else:
        print(f"declared threshold: framework stays >= {100*args.bar:.0f}% win-rate down to "
              f"{thr/60:.1f} min ({thr:.0f}s) reconciliation")
    if args.per_cell:
        print("=" * 78)
        for cell in ("cell1", "cell2", "cell3", "cell4", "cell5"):
            if cell in RECONCILER_BLIND_CELLS:
                print(f"  {cell}: reconciliation BLIND SPOT — terraform apply cannot revert the drift; "
                      f"framework wins unconditionally (win-rate 100% at every interval). Not modelled.")
                continue
            ct = load_framework_times(records, cell=cell)
            if not ct:
                continue
            cc = win_rate_curve(ct, args.intervals, args.apply_seconds, apply_samples=apply_samples, seed=args.seed)
            cthr = declared_threshold(cc, args.bar)
            thr_s = "never" if cthr is None else f"{cthr/60:.1f} min"
            print(f"  {cell}: n={len(ct)}  median {_stats.median(ct):.1f}s  "
                  f">= {100*args.bar:.0f}% down to {thr_s}")
    print("=" * 78)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
