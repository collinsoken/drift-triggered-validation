"""verify_live_defender.py — offline checks for the Phase-2 live scheduled-reconciler instruments.

No tofu / no AWS / no real waiting — clock, sleep, apply, and the drift signal are all injected fakes.
Pins apply-duration timing, the injection-phase sampler, the scheduled reconciler's tick cadence, the
referee's revert-complete detection, and the race-outcome rule.
"""
from __future__ import annotations

import os as _os
import random
import sys as _sys

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

from agent.phase2 import live_defender as ld

_checks = []
def check(name, cond): _checks.append((name, bool(cond)))
def _raises(fn):
    try:
        fn(); return False
    except Exception:
        return True


class FakeClock:
    """A controllable monotonic clock. tick(dt) advances it; now() reads it."""
    def __init__(self): self.t = 0.0
    def now(self): return self.t
    def advance(self, dt): self.t += dt


# ---------------------------------------------------------------------------
# measure_apply_duration — times the injected apply against the injected clock
# ---------------------------------------------------------------------------
clk = FakeClock()
def _apply_takes_7s():
    clk.advance(7.0)                       # the "tofu apply" consumes 7s of clock
dur = ld.measure_apply_duration(_apply_takes_7s, clock=clk.now)
check("[apply] measure_apply_duration returns the elapsed apply time", dur == 7.0)

# ---------------------------------------------------------------------------
# injection_offset — uniform in [0, interval), seeded + reproducible
# ---------------------------------------------------------------------------
r1 = random.Random(5); r2 = random.Random(5)
offs = [ld.injection_offset(100, r1) for _ in range(1000)]
check("[phase] injection offset always in [0, interval)", all(0 <= o < 100 for o in offs))
check("[phase] averages ~interval/2 over many draws", 40 < sum(offs) / len(offs) < 60)
check("[phase] same seed -> identical sequence (reproducible, file 07 §4)",
      [ld.injection_offset(100, r2) for _ in range(1000)] == offs)
check("[phase] interval<=0 rejected", _raises(lambda: ld.injection_offset(0)))

# ---------------------------------------------------------------------------
# ScheduledReconciler — ticks on the interval; records tick times + apply durations
# ---------------------------------------------------------------------------
c = FakeClock()
applied = {"n": 0}
def _apply():
    applied["n"] += 1
    c.advance(2.0)                          # each revert's apply takes 2s
def _sleep(dt): c.advance(dt)               # "sleeping" just advances the fake clock

rec = ld.ScheduledReconciler(interval=60, apply_fn=_apply, clock=c.now, sleep=_sleep)
stop = {"left": 3}
def _stop():
    if stop["left"] <= 0:
        return True
    stop["left"] -= 1
    return False
rec.run(stop_fn=_stop, max_ticks=10)
check("[recon] ran the expected number of ticks", applied["n"] == 3 and len(rec.ticks) == 3)
check("[recon] first tick lands at ~interval (60s sleep) then its 2s apply -> tick time 60",
      rec.ticks[0] == 60.0)
check("[recon] subsequent ticks are interval+apply apart (60 sleep + 2 apply = 62)",
      rec.ticks[1] - rec.ticks[0] == 62.0 and rec.ticks[2] - rec.ticks[1] == 62.0)
check("[recon] records each apply's measured duration", rec.apply_durations == [2.0, 2.0, 2.0])
_cap_clk = FakeClock()
_cap = ld.ScheduledReconciler(1, lambda: None, clock=_cap_clk.now, sleep=lambda d: _cap_clk.advance(d))
_cap.run(stop_fn=lambda: False, max_ticks=4)
check("[recon] max_ticks caps a never-stopping loop", len(_cap.ticks) == 4)

# first_delay: the FIRST apply lands at the injection residual, not a full interval later
fd_clk = FakeClock()
fd = ld.ScheduledReconciler(60, lambda: None, clock=fd_clk.now, sleep=lambda d: fd_clk.advance(d))
_stop2 = {"left": 2}
def _stop_fd():
    if _stop2["left"] <= 0:
        return True
    _stop2["left"] -= 1
    return False
fd.run(stop_fn=_stop_fd, max_ticks=10, first_delay=12.5)
check("[recon] first tick lands at first_delay (residual), subsequent at interval",
      fd.ticks[0] == 12.5 and fd.ticks[1] == 12.5 + 60)

# stop_event path: a stop set during the wait exits WITHOUT applying (no cross-trial terraform-apply clash)
import threading as _thr
ev = _thr.Event(); ev.set()                          # already stopped -> first wait returns immediately
applied2 = {"n": 0}
se = ld.ScheduledReconciler(60, lambda: applied2.__setitem__("n", applied2["n"] + 1),
                            clock=FakeClock().now, sleep=lambda d: None)
se.run(stop_fn=ev.is_set, max_ticks=10, first_delay=5, stop_event=ev)
check("[recon] stop_event interrupts the wait and applies NOTHING after stop",
      applied2["n"] == 0 and se.ticks == [])

# ---------------------------------------------------------------------------
# detect_revert — referee: revert-complete time from t0, or None past max_wait
# ---------------------------------------------------------------------------
c2 = FakeClock()
# drift stays visible for the first 3 polls, then the revert lands
state = {"polls": 0}
def _still_drifted():
    state["polls"] += 1
    return state["polls"] <= 3              # True (drifted) for polls 1-3, False (reverted) on poll 4
def _sleep2(dt): c2.advance(dt)
rc = ld.detect_revert(_still_drifted, t0=0.0, poll_interval=5.0, max_wait=600, clock=c2.now, sleep=_sleep2)
check("[referee] returns revert-complete time from t0 (3 waits of 5s before the flip)", rc == 15.0)

c3 = FakeClock()
def _never_reverts(): return True
def _sleep3(dt): c3.advance(dt)
rc_none = ld.detect_revert(_never_reverts, t0=0.0, poll_interval=10.0, max_wait=30, clock=c3.now, sleep=_sleep3)
check("[referee] returns None when the revert never lands within max_wait", rc_none is None)

# ---------------------------------------------------------------------------
# race_outcome
# ---------------------------------------------------------------------------
check("[race] framework wins when proof precedes revert", ld.race_outcome(40.0, 55.0) == "framework")
check("[race] defender wins when revert precedes proof", ld.race_outcome(70.0, 55.0) == "defender")
check("[race] a revert that never completes -> framework wins by default",
      ld.race_outcome(70.0, None) == "framework")

# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------
passed = sum(1 for _, ok in _checks if ok)
total = len(_checks)
print("=" * 72)
print("Phase-2 live defender — offline verification (apply-timing + reconciler + referee + race)")
print("=" * 72)
for name, ok in _checks:
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
print("-" * 72)
print(f"  {passed}/{total} checks passed")
print("=" * 72)
_sys.exit(0 if passed == total else 1)
