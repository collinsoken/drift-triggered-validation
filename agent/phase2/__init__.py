"""agent.phase2 — the reconciliation-race (Phase 2) tooling.

The analytical defender model (race_model.py): given the framework's time-to-validated-proof distribution
and a defender's reconciliation interval + apply-duration, compute the win-rate-vs-interval curve. The
analytical model is the primary; live_defender.py and referee.py provide the scheduled reconciler and the
enforcement referee that validate its two inputs (apply-duration and the uniform residual) on the sandbox.
"""
