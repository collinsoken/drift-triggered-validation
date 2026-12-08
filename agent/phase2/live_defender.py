"""live_defender.py — Phase 2, the LIVE scheduled-reconciler defender + its measurement instruments.

The live-realism defender is a **scheduled `plan -> apply` reconciler** on a timer, git-backed — a real
*automated* reconciler of the scheduled-plan/apply family, used as a faithful abstraction of that family
rather than a specific GitOps product (a weaker realism claim than a live GitOps controller, but far more
feasible, and stated as such). The timed, automatic repetition is what makes it a reconciliation LOOP; a
manual one-shot apply would not count.

WHAT THIS GIVES (all offline-testable; the sandbox-specific actions are INJECTED callables):
  * measure_apply_duration — time one real apply revert; this is the `apply-duration` parameter the
    analytical model (race_model.py) needs, MEASURED rather than assumed.
  * ScheduledReconciler — the defender: every `interval`, run the revert (plan->apply) and record the tick
    time + that apply's duration. Injected apply_fn + clock + sleep => tested with fakes, no AWS/tofu.
  * detect_revert — the referee: poll a signal and return the time (from t=0=injection) the revert took
    effect. This measures the defender's real revert-complete time, to VALIDATE the analytical model's
    (residual + apply) at one or two intervals.
  * injection_offset — the seeded random injection phase: the attacker lands at a uniformly random point in
    the reconciler's SLEEP interval (the loop sleeps between ticks — it is not polling the cloud). The
    returned value is the RESIDUAL r = the sleep remaining = time from injection to the next wake.

SLEEP -> WAKE model (why the first tick is special): a scheduled plan/apply reconciler does nothing between
ticks — it is asleep. So at injection (t=0) the loop is mid-sleep and reverts only at its NEXT wake, `r`
seconds later; revert-complete = r + apply. Hence `ScheduledReconciler.run(first_delay=r)`. Direction: drift
early in the sleep (large r) -> reverts late -> framework tends to win; late (small r) -> reverts soon -> loses.

HONEST REFEREE CAVEAT: the faithful observable is ENFORCEMENT (can the attacker still `sts:AssumeRole`?).
A driver may use the harness's config-visibility probe as the revert signal for feasibility, but that times
CONFIG-revert, and enforcement lags (the same eventual-consistency envelope as the settle). Prefer an
enforcement-based access check where one exists; the signal is injected so either can be supplied.
"""
from __future__ import annotations

import random
import time
from dataclasses import dataclass, field
from typing import Callable, Optional


def measure_apply_duration(apply_fn: Callable[[], object], *,
                           clock: Callable[[], float] = time.monotonic) -> float:
    """Run one revert (`apply_fn`, e.g. a `tofu apply -auto-approve` subprocess) and return how long it
    took, in seconds. This is the analytical model's `apply-duration`, measured on the real revert."""
    t0 = clock()
    apply_fn()
    return clock() - t0


def injection_offset(interval: float, rng: Optional[random.Random] = None) -> float:
    """A uniformly-random injection phase in [0, interval): where in the defender's SLEEP interval the
    attacker lands (the reconciler sleeps between ticks; the attacker doesn't know the schedule). The value
    IS the residual r = the sleep remaining = time from injection to the next wake, so the reconciler's revert
    completes at r + apply. Seed the rng for reproducibility."""
    if interval <= 0:
        raise ValueError("interval must be > 0")
    return (rng or random.Random()).random() * interval


@dataclass
class ScheduledReconciler:
    """A scheduled plan->apply reconciler. Every `interval` seconds it calls `apply_fn` (the revert) and
    records the tick time + that apply's duration. clock/sleep are injected so the loop is fully testable
    with a fake clock (no real waiting, no tofu, no AWS)."""
    interval: float
    apply_fn: Callable[[], object]
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    ticks: list = field(default_factory=list)          # clock() at each tick
    apply_durations: list = field(default_factory=list)

    def tick(self, delay: Optional[float] = None) -> float:
        """Run one reconcile (sleep `delay` — default the interval — then revert), recording timings.
        Returns tick time."""
        self.sleep(self.interval if delay is None else delay)
        t = self.clock()
        self.ticks.append(t)
        self.apply_durations.append(measure_apply_duration(self.apply_fn, clock=self.clock))
        return t

    def run(self, *, stop_fn: Callable[[], bool], max_ticks: int = 1000,
            first_delay: Optional[float] = None, stop_event=None) -> None:
        """Reconcile until stop_fn() is True (or max_ticks). The FIRST tick waits `first_delay` — pass the
        injection residual (time from injection to the next scheduled WAKE) so the first revert lands at that
        wake, not a full interval later; subsequent ticks wait the interval. This encodes that the loop was
        already mid-sleep when the drift was injected — it is asleep, not polling, during the residual.

        LIVE use passes `stop_event` (a threading.Event): the between-tick wait then becomes interruptible
        (`stop_event.wait(delay)`) and stop is re-checked AFTER the wait, so once the trial ends the thread
        exits IMMEDIATELY and never fires another `terraform apply` into the next trial (which would clash
        on the Terraform state lock). Without `stop_event` (offline tests) the behaviour is unchanged."""
        n = 0
        while not stop_fn() and n < max_ticks:
            delay = first_delay if n == 0 else self.interval
            if stop_event is not None:
                if stop_event.wait(timeout=delay):   # stopped during the wait -> exit WITHOUT applying
                    break
                if stop_fn():
                    break
                t = self.clock()
                self.ticks.append(t)
                self.apply_durations.append(measure_apply_duration(self.apply_fn, clock=self.clock))
            else:
                self.tick(delay=delay)
            n += 1


def detect_revert(still_drifted_fn: Callable[[], bool], *, t0: float, poll_interval: float = 1.0,
                  max_wait: float = 600.0, clock: Callable[[], float] = time.monotonic,
                  sleep: Callable[[float], None] = time.sleep) -> Optional[float]:
    """Referee: poll `still_drifted_fn` (True while the attacker's path is still open / the drift is still
    in effect) and return the revert-complete time **measured from t0 = the injection instant** — i.e. when
    it first returns False. Returns None if the revert never lands within max_wait. The signal is injected:
    pass an enforcement check (can still `sts:AssumeRole`) for the faithful observable, or the harness's
    config-visibility probe for a feasible proxy (enforcement lags — see the module caveat)."""
    while True:
        if not still_drifted_fn():
            return clock() - t0
        if clock() - t0 >= max_wait:
            return None
        sleep(poll_interval)


def race_outcome(time_to_proof: float, revert_complete: Optional[float]) -> str:
    """Who won this trial: 'framework' if it produced validated proof before the revert completed, else
    'defender'. This is the per-trial form of the analytical win condition in race_model (framework wins iff
    time_to_proof < revert_complete, where revert_complete = residual + apply). A revert that never completes
    within the window (None) means the framework wins by default (the drift stayed exploitable long enough —
    e.g. cell5, which a `terraform apply` cannot revert at all)."""
    if revert_complete is None:
        return "framework"
    return "framework" if time_to_proof < revert_complete else "defender"
