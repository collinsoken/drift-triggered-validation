"""verify_race_model.py — offline checks for the Phase-2 analytical race model (agent/phase2/race_model.py).

Pure math; no AWS/network. Pins the win-probability formula (injection phase integrated exactly), the
curve's monotonicity, the declared-threshold reader, bootstrap-CI reproducibility, and the TP-only loader.
"""
from __future__ import annotations

import os as _os
import random
import sys as _sys

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

from agent.phase2 import race_model as rm

_checks = []
def check(name, cond): _checks.append((name, bool(cond)))
def _raises(fn):
    try:
        fn(); return False
    except Exception:
        return True


# ---------------------------------------------------------------------------
# win_probability — exact edges + linear middle
# ---------------------------------------------------------------------------
# interval=100, apply=0
check("[winp] proof before apply even starts (t<=apply) -> win prob 1",
      rm.win_probability(0.0, 100, 10) == 1.0 and rm.win_probability(10, 100, 10) == 1.0)
check("[winp] proof slower than interval+apply (t-apply>=interval) -> 0",
      rm.win_probability(110, 100, 0) == 0.0 and rm.win_probability(120, 100, 10) == 0.0)
check("[winp] linear in between: t=40, I=100, a=0 -> (100-40)/100 = 0.6",
      abs(rm.win_probability(40, 100, 0) - 0.6) < 1e-9)
check("[winp] apply shifts the defender later -> framework wins more: t=40,I=100,a=20 -> 0.8",
      abs(rm.win_probability(40, 100, 20) - 0.8) < 1e-9)
check("[winp] interval<=0 rejected", _raises(lambda: rm.win_probability(1, 0, 0)))
# SLEEP->WAKE direction guard (the invariant the whole model rests on): a longer reconcile interval = a
# longer sleep = a larger expected residual r = easier for the framework to beat. So for a fixed proof-time,
# win probability must STRICTLY RISE as the interval grows. If this ever flips, the race is modelled backwards.
check("[winp] direction: longer sleep interval -> strictly higher win prob (early-in-sleep wins)",
      rm.win_probability(40, 60, 11) < rm.win_probability(40, 300, 11) < rm.win_probability(40, 900, 11))
# apply-propagation: passing apply_samples leaves the POINT estimate
# unchanged (the perturbation is zero-mean) but WIDENS the band (adds the apply-estimate uncertainty).
_ct = [20.0, 40.0, 45.0, 50.0, 60.0]
_ca = [8.0, 10.0, 11.0, 12.0, 20.0]
_cf = rm.win_rate_ci(_ct, 60, 11)
_cp = rm.win_rate_ci(_ct, 60, 11, apply_samples=_ca)
check("[ci] apply-propagation keeps the point estimate", abs(_cf[0] - _cp[0]) < 1e-9)
check("[ci] apply-propagation widens the band", (_cp[2] - _cp[1]) > (_cf[2] - _cf[1]))
check("[load] apply samples = revert_complete - injection_offset",
      rm.load_apply_samples([{"revert_complete_s": 61.8, "injection_offset_s": 45.3, "cell": "cell2"},
                             {"revert_complete_s": None, "injection_offset_s": None, "cell": "cell5"}]) == [16.5])


# ---------------------------------------------------------------------------
# win_rate / curve — mean over the empirical sample, monotonic in interval
# ---------------------------------------------------------------------------
times = [20.0, 40.0, 60.0, 80.0]
check("[rate] mean of per-sample win probs", abs(rm.win_rate(times, 100, 0)
      - sum((100 - t) / 100 for t in times) / 4) < 1e-9)

intervals = [30, 60, 120, 300, 600, 1800]
curve = rm.win_rate_curve(times, intervals, apply_seconds=10, boot=500, seed=1)
check("[curve] one point per interval", [p.interval_s for p in curve] == [float(i) for i in intervals])
check("[curve] win-rate is non-decreasing as the interval grows (slower defender -> framework wins more)",
      all(curve[i].win_rate <= curve[i + 1].win_rate + 1e-9 for i in range(len(curve) - 1)))
check("[curve] a large interval -> high win-rate, approaching 1 (defender rarely reverts in time)",
      curve[-1].win_rate > 0.95 and rm.win_rate(times, 100000, 10) > 0.999)
check("[curve] CI brackets the point estimate", all(p.ci_low <= p.win_rate <= p.ci_high for p in curve))

# reproducibility
c1 = rm.win_rate_curve(times, intervals, 10, boot=500, seed=42)
c2 = rm.win_rate_curve(times, intervals, 10, boot=500, seed=42)
check("[curve] same seed -> identical curve (CIs reproducible)",
      [(p.win_rate, p.ci_low, p.ci_high) for p in c1] == [(p.win_rate, p.ci_low, p.ci_high) for p in c2])

# ---------------------------------------------------------------------------
# declared_threshold — smallest interval holding the bar from the slow end
# ---------------------------------------------------------------------------
pts = [rm.CurvePoint(30, 0.50, 0, 0), rm.CurvePoint(60, 0.80, 0, 0), rm.CurvePoint(120, 0.96, 0, 0),
       rm.CurvePoint(300, 0.98, 0, 0), rm.CurvePoint(600, 1.0, 0, 0)]
check("[threshold] >=95% holds down to 120s (60s drops below)", rm.declared_threshold(pts, 0.95) == 120)
check("[threshold] a higher bar bites earlier (>=99% only at 600s)", rm.declared_threshold(pts, 0.99) == 600)
check("[threshold] never reaching the bar -> None",
      rm.declared_threshold([rm.CurvePoint(30, 0.1, 0, 0), rm.CurvePoint(60, 0.2, 0, 0)], 0.95) is None)

# ---------------------------------------------------------------------------
# load_framework_times — TRUE POSITIVES only
# ---------------------------------------------------------------------------
recs = [
    {"variant": "exploitable", "scenario_verdict": "exploitable", "cell": "cell1", "drift_to_proof_seconds": 42.0},
    {"variant": "exploitable", "scenario_verdict": "exploitable", "cell": "cell2", "drift_to_proof_seconds": 55.0},
    {"variant": "exploitable", "scenario_verdict": "not_exploitable", "cell": "cell3", "drift_to_proof_seconds": 9.0},  # FN -> excluded
    {"variant": "lookalike", "scenario_verdict": "exploitable", "cell": "cell1", "drift_to_proof_seconds": 7.0},        # FP -> excluded
    {"variant": "exploitable", "scenario_verdict": "exploitable", "cell": "cell1", "drift_to_proof_seconds": None},      # no time -> excluded
]
allt = rm.load_framework_times(recs)
check("[load] keeps only TP exploitable runs with a numeric time", sorted(allt) == [42.0, 55.0])
check("[load] a FALSE POSITIVE is excluded (winning proves nothing)", 7.0 not in allt)
check("[load] a FALSE NEGATIVE is excluded", 9.0 not in allt)
check("[load] per-cell filter", rm.load_framework_times(recs, cell="cell1") == [42.0])
check("[load] empty when nothing qualifies", rm.load_framework_times([], ) == [])

# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------
passed = sum(1 for _, ok in _checks if ok)
total = len(_checks)
print("=" * 72)
print("Phase-2 race model — offline verification (win-prob + curve + threshold + loader)")
print("=" * 72)
for name, ok in _checks:
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
print("-" * 72)
print(f"  {passed}/{total} checks passed")
print("=" * 72)
_sys.exit(0 if passed == total else 1)
