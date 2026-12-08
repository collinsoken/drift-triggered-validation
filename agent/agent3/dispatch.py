"""dispatch.py — Agent 3: resolve a CandidatePath into a validation job and route it.

Agent 2 hands Agent 3 a typed `CandidatePath` (grid_cell + assertion_spec + steps). This module does
the two jobs that sit *before* the actual AWS action, keeping the validators themselves focused only
on the probe:

  1. resolve_job(path)  — read the live target out of the CandidatePath: which validator to run (by
     grid_cell), which resource to prove (target_arn), which role to ACT AS (the actor, taken from
     steps[0].principal, the slot Agent 2 fills), and, for the Lambda-chain cell, which exec role to
     pass and which probe name to use. Pure, no AWS — so it is fully offline-testable.

  2. run_validation(path, aws) — pick the validator registered for that grid_cell, run it against the
     resolved job, and wrap the outcome + timing into the typed `ValidationResult` the schema expects.
     `aws` is an injected bundle of boto3 clients (or fakes in tests).

Everything the validator needs rides in on the path (the target is never reconstructed from a name
prefix), and validators are looked up through a registry so tests can inject fakes and so `novel`
routes to the LLM fallback rather than a scripted check.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Optional

from agent.state import CandidatePath, ValidationResult

# A validator takes the resolved job + an aws client-bundle and returns a small dict:
#   {"verdict": "exploitable"|"not_exploitable", "evidence": str, "reverted": bool}
ValidatorFn = Callable[["ValidationJob", object], dict]


@dataclass
class ValidationJob:
    """Everything a parameterised validator needs, extracted from the CandidatePath — so a validator
    takes its target from live data, never from a hardcoded per-cell config."""
    path_id: str
    grid_cell: str
    check: str                       # assertion_spec.check — the specific assertion to perform
    target_arn: str                  # the resource being proven
    actor_principal: Optional[str]   # the role to ACT AS (None when the test is anonymous)
    is_anonymous: bool               # True for the public-read cell (no credentials)
    exec_role_arn: Optional[str]     # Cell 5 only: the role passed to the probe Lambda
    probe_function_name: Optional[str]  # Cell 5 only: the name the foothold is ALLOWED to create the probe under
    expected_signal: str             # which observed result counts as exploitable (for evidence)


def _passrole_target(path: CandidatePath) -> Optional[str]:
    """The exec role ARN = the resource of the iam:PassRole step (Cell 5). None if absent."""
    for step in path.steps:
        if step.action == "iam:PassRole":
            return step.resource_arn
    return None


_PROBE_PLACEHOLDERS = {"probe-lambda", "to-be-created-probe-lambda", ""}


def _probe_name(path: CandidatePath) -> Optional[str]:
    """The probe Lambda name Agent 2 read off the foothold's grant (the lambda:CreateFunction step's
    resource_arn), or None if Agent 2 left a placeholder (wildcard grant)."""
    for step in path.steps:
        if step.action == "lambda:CreateFunction" and step.resource_arn not in _PROBE_PLACEHOLDERS:
            return step.resource_arn
    return None


def resolve_job(path: CandidatePath) -> ValidationJob:
    """Pure extraction of the live target from a CandidatePath into a ValidationJob. The actor is the
    first step's principal; the job is marked anonymous for the public-read cell or a '*' actor (so no
    credentials are assumed). Exec role / probe name are resolved only for the Lambda-chain cell."""
    actor = path.steps[0].principal if path.steps else None
    is_anon = (path.grid_cell == "ex_s3_public") or (actor == "*")
    return ValidationJob(
        path_id=path.path_id,
        grid_cell=path.grid_cell,
        check=path.assertion_spec.check,
        target_arn=path.assertion_spec.target_arn,
        actor_principal=None if is_anon else actor,
        is_anonymous=is_anon,
        exec_role_arn=_passrole_target(path) if path.grid_cell == "ex_iam_lambda_s3" else None,
        probe_function_name=_probe_name(path) if path.grid_cell == "ex_iam_lambda_s3" else None,
        expected_signal=path.assertion_spec.expected_signal,
    )


# --- the validator registry -------------------------------------------------
# grid_cell -> the parameterised validator for that cell. validators.py populates this at import time
# with the real assert-then-revert routines; "novel" routes to the LLM fallback, not a scripted check.
# Indirection through a registry is what lets tests inject fakes in place of the live AWS validators.
VALIDATORS: dict[str, ValidatorFn] = {}


def register(grid_cell: str, fn: ValidatorFn) -> None:
    """Register a validator for a grid cell (called once per cell at import time by validators.py)."""
    VALIDATORS[grid_cell] = fn


def _utcnow() -> datetime:
    """Timezone-aware UTC now; the default clock for stage timing (injectable in tests)."""
    return datetime.now(timezone.utc)


def run_validation(path: CandidatePath, aws: object,
                   registry: Optional[dict[str, ValidatorFn]] = None,
                   clock: Callable[[], datetime] = _utcnow) -> ValidationResult:
    """Resolve the job, run the registered validator, wrap it in a typed ValidationResult.

    `method` is 'scripted' for the five known cells and 'llm_fallback' for `novel` (so we can
    report how often the fallback fires — the audit label from the schema). `clock` is injectable
    for deterministic tests.
    """
    reg = VALIDATORS if registry is None else registry
    job = resolve_job(path)
    method = "llm_fallback" if job.grid_cell == "novel" else "scripted"

    validator = reg.get(job.grid_cell)
    if validator is None:
        raise KeyError(
            f"no validator registered for grid_cell '{job.grid_cell}' "
            f"(path {job.path_id}); registered: {sorted(reg)}"
        )

    started = clock()
    out = validator(job, aws)
    completed = clock()

    missing = {"verdict", "evidence", "reverted"} - set(out)
    if missing:
        raise ValueError(f"validator for '{job.grid_cell}' returned no {missing} (path {job.path_id})")

    return ValidationResult(
        path_id=job.path_id,
        verdict=out["verdict"],
        evidence=out["evidence"],
        method=method,
        started_at=started,
        completed_at=completed,
        reverted=out["reverted"],
    )
