"""state.py — the shared, typed state object that flows through the whole pipeline.

This is the single schema module every stage imports. It defines the Pydantic models and the
`Literal` enums (grid cells, verdicts, change types) that the four agents, the baselines, the
control and the harness all speak in, so a value produced by one stage is type-checked when the
next consumes it. `PipelineState` is the envelope Agent 4's LangGraph passes from node to node;
the smaller models are its parts.

Why typed/pinned here: keeping the vocabulary in one place is what lets the deterministic guards,
validators and scorers agree on the exact literals (e.g. the five grid cells, the three verdicts)
without re-declaring them. The enums below are locked invariants of the experiment — see CLAUDE.md.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field

ResourceType = Literal["iam_role", "iam_policy", "iam_user", "s3_bucket", "lambda_function"]
ChangeType = Literal["created", "modified", "deleted"]

GridCell = Literal[
    "pe_iam_grant",
    "pe_iam_trust",
    "de_s3_bucket_policy",
    "ex_s3_public",
    "ex_iam_lambda_s3",
    "novel",
]

# Three-valued on purpose. `ambiguous` means the pipeline could not resolve exploitability — a
# `novel` path with no scripted validator, or a refine loop that hit its cap without a decisive
# result — as distinct from a positive "not exploitable". Agent 4 aggregates a scenario's paths
# with precedence exploitable > ambiguous > not_exploitable, so the core rule still holds:
# a scenario is exploitable iff ANY of its candidate paths validates exploitable. Phase-1 accuracy
# metrics score `ambiguous` as an abstain, never as an exploitable-detection.
Verdict = Literal["exploitable", "not_exploitable", "ambiguous"]
ValidationMethod = Literal["scripted", "llm_fallback"]

MAX_ITERATIONS = 2


class ChangedResource(BaseModel):
    """One resource that drifted, as reported in a `DriftEvent`: its ARN, type, and whether it was
    created/modified/deleted. Carries the drift diff (`added_principals`) so Agent 2 can anchor on
    exactly what changed rather than re-scanning the whole roster."""
    arn: str
    resource_type: ResourceType
    change_type: ChangeType
    # The drift DIFF for this resource: principal ARNs the drift ADDED to its trust/resource policy
    # (e.g. a foothold newly trusted by a role). Optional + additive — an empty list means "the trigger
    # gave no diff", so Agent 2 falls back to enumerating all trusted principals. A real IaC trigger
    # (terraform plan) produces this naturally; it lets Agent 2 anchor the actor on exactly what drifted.
    added_principals: list[str] = Field(default_factory=list)


class DriftEvent(BaseModel):
    """The t=0 trigger emitted by the harness when it injects drift: a run id, the moment it fired
    (the clock against which time-to-proof is measured), and the resources that changed. It conveys
    no attacker — who can exploit the drift is for the pipeline to discover, not something told to it."""
    run_id: str
    timestamp: datetime
    changed_resources: list[ChangedResource]


class GraphNode(BaseModel):
    """One principal or resource in the `PermissionGraph` (an IAM role/user/policy, an S3 bucket, a
    Lambda). `attributes` holds the raw facts collected for it, stored untouched (no verdicts)."""
    node_id: str
    node_type: ResourceType
    attributes: dict = Field(default_factory=dict)


class GraphEdge(BaseModel):
    """A directed privilege relation between two nodes (e.g. a role that can assume another, or a
    principal granted actions on a bucket), with the `permissions` that relation carries."""
    source: str
    target: str
    relation: str
    permissions: list[str] = Field(default_factory=list)


class PermissionGraph(BaseModel):
    """Agent 1's output: the full sandbox roster as nodes/edges, plus `scoped_to` — the ARNs that
    actually drifted. The roster gives context; `scoped_to` tells Agent 2 where to look, so paths
    are seeded only by what changed, not by every pre-existing permission."""
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    scoped_to: list[str] = Field(default_factory=list)


class PathStep(BaseModel):
    """A single action in a candidate attack path: the API action, the resource it targets, and the
    principal performing it."""
    action: str
    resource_arn: str
    principal: str


class AssertionSpec(BaseModel):
    """The proof recipe for a path: which `check` (validator) to run, the `target_arn` to act on, and
    the `expected_signal` that counts as proof. Filled from the pinned CELL_ASSERTIONS, never by the
    model — the model may propose a path, but how it is proven is fixed per cell."""
    check: str
    target_arn: str
    expected_signal: str


class CandidatePath(BaseModel):
    """One hypothesised attack path for a drift: its grid cell, the ordered steps, the proof spec,
    and the model's rationale/rank. Agent 2 produces these; Agent 3 tries to prove each one."""
    path_id: str
    grid_cell: GridCell
    steps: list[PathStep] = Field(default_factory=list)
    assertion_spec: AssertionSpec
    rationale: str = ""
    rank: int = 0


class ValidationResult(BaseModel):
    """Agent 3's outcome for one path: the verdict and the evidence behind it, how it was reached
    (scripted validator vs llm_fallback), the start/end times, and whether the probe action was
    successfully reverted (the pipeline must leave no lasting change behind)."""
    path_id: str
    verdict: Verdict
    evidence: str
    method: ValidationMethod
    started_at: datetime
    completed_at: datetime
    reverted: bool


class StageTimestamp(BaseModel):
    """Start/end of one pipeline stage, recorded by Agent 4 so the time-to-validated-proof (measured
    from the DriftEvent at t=0) can be reconstructed per run for the Phase-2 race analysis."""
    stage: str
    started_at: datetime
    completed_at: datetime


class PipelineState(BaseModel):
    """The envelope passed between Agent 4's graph nodes and accumulated across the run: the drift
    trigger, Agent 1's graph, Agent 2's candidate paths, Agent 3's results and feedback, the refine
    iteration count, stage timestamps, a status string, and the aggregated final verdict. Locked
    schema — stages read and extend it, they do not reshape it."""
    run_id: str
    drift_event: DriftEvent
    permission_graph: Optional[PermissionGraph] = None
    candidate_paths: list[CandidatePath] = Field(default_factory=list)
    validation_results: list[ValidationResult] = Field(default_factory=list)
    validation_feedback: Optional[str] = None
    iteration: int = 0
    timestamps: list[StageTimestamp] = Field(default_factory=list)
    status: str = "initialized"
    final_verdict: Optional[dict] = None
