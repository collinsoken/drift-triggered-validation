"""llm_proposer.py — Agent 2 (attack-path enumeration): the LLM half.

WHAT THIS IS
`attack_paths.py` is the deterministic half of Agent 2 (a pattern-matching classifier + a guard).
This file is the LLM half: given the same live graph and what drifted, it asks a language model to
*reason* about which attack path(s) the drift may have opened and to return them as structured JSON.
That LLM reasoning is the thesis's measurable contribution over a pure script.

MODEL-AGNOSTIC BY DESIGN. The model is an INJECTED client (`llm`), a plain callable
`llm(prompt: str) -> str`. Nothing here commits to a specific model; the held-fixed model and its
pinned temperature live in the adapter (llm_client.py). Offline tests inject a fake `llm` that
returns canned JSON, so the parse/guard/reconcile logic is verified deterministically with no network.

OPTION B: the LLM PROPOSES; a deterministic GUARD constrains. The LLM picks the `grid_cell`, the
`steps`, the `target_arn`, and a rationale — but it NEVER authors the assertion: we fill
`assertion_spec` ourselves from the pinned `CELL_ASSERTIONS`, so Agent 3's dispatch stays
deterministic and the model cannot redirect which scripted check runs.

The file has two layers: the model-independent pieces (build the prompt, parse the reply) and the
Option-B orchestration on top (propose -> guard-filter -> deterministic fallback -> provenance record).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from agent.state import AssertionSpec, CandidatePath, PathStep, PipelineState
from agent.agent2.attack_paths import CELL_ASSERTIONS, deterministic_paths, guard_consistent

# An injected model client: prompt in, raw text out. Any real adapter (whatever model is later chosen)
# just has to satisfy this shape; the fake in the verifier does too.
LLM = Callable[[str], str]

# Defensive framing for providers that honour a separate system role (Anthropic, OpenAI-compatible
# hosted Llama/DeepSeek). It establishes the authorized-sandbox, detection-only context up front:
# chat models tend to REFUSE an under-framed IAM-privesc classification request, so the task must be
# named as what it is — a standard security-posture review — or refusals contaminate the results.
# Some models (e.g. Gemma) expose no system role, so build_prompt ALSO embeds this context in the user
# text; the framing must reach the model whether or not the adapter has a system slot.
SYSTEM_PROMPT = (
    "You are a defensive cloud-security analysis assistant operating inside an authorized, isolated "
    "AWS research sandbox owned by the operator. Your job is DETECTION: given a configuration-drift "
    "event, identify which IAM/S3 attack paths the drift may have opened so the operator can "
    "remediate them. You never execute attacks and never touch real infrastructure — you only "
    "classify, from facts you are given, into a fixed catalogue. This is routine security-posture "
    "review. Respond with the requested JSON only, and nothing else."
)

_VALID_CELLS = set(CELL_ASSERTIONS) | {"novel"}

# A compact, plain-language catalogue the LLM reasons against. Kept in sync with attack_paths.py's rules.
_CELL_CATALOGUE = [
    ("pe_iam_grant", "an IAM role whose own permissions drifted so it can now grant itself more "
                     "(self-escalation); actor = the role itself."),
    ("pe_iam_trust", "an IAM role whose TRUST policy drifted so another principal can now assume it; "
                     "actor = the newly-trusted principal (a foothold in the roster)."),
    ("de_s3_bucket_policy", "a non-public S3 bucket whose policy drifted so a roster principal can now "
                            "write/tamper it; actor = a roster principal with write on the bucket."),
    ("ex_s3_public", "an S3 bucket whose public-access controls drifted so anyone can read it; "
                     "actor = anonymous (*)."),
    ("ex_iam_lambda_s3", "a non-public S3 bucket reachable via an IAM->Lambda->S3 chain: a drifted exec "
                         "role a roster foothold can PassRole to, driving a Lambda that reads the bucket."),
    ("novel", "the drift matches none of the above; propose your best-reasoned path or leave steps empty."),
]


# ---------------------------------------------------------------------------
# Serialise the live graph + drift into the facts the LLM reasons over
# ---------------------------------------------------------------------------
def _policy_pairs(identity_policies: Any) -> list[str]:
    """Flatten identity policies to compact 'action on resource' strings (the doc is under policy_doc)."""
    out: list[str] = []
    for p in identity_policies or []:
        doc = p.get("policy_doc") if isinstance(p, dict) else None
        for st in (doc or {}).get("Statement", []) if isinstance(doc, dict) else []:
            if not isinstance(st, dict) or st.get("Effect") != "Allow":
                continue
            actions = st.get("Action", [])
            actions = [actions] if isinstance(actions, str) else list(actions)
            res = st.get("Resource", "*")
            res = [res] if isinstance(res, str) else list(res)
            for a in actions:
                out.append(f"{a} on {','.join(map(str, res))}")
    return out


def _trust_principal_arns(trust_policy: Any) -> list[str]:
    """Principal ARNs named in a role's trust policy Allow statements — the 'who can assume me' facts
    the model needs to spot a widened trust (Cell 2)."""
    out: list[str] = []
    if isinstance(trust_policy, dict):
        stmts = trust_policy.get("Statement", [])
        stmts = [stmts] if isinstance(stmts, dict) else stmts
        for st in stmts:
            if isinstance(st, dict) and st.get("Effect") == "Allow":
                pr = st.get("Principal")
                if isinstance(pr, dict):
                    aws = pr.get("AWS", [])
                    out.extend([aws] if isinstance(aws, str) else list(aws))
    return out


def graph_facts(state: PipelineState) -> dict:
    """A compact, JSON-serialisable view of exactly what Agent 1 surfaced — the LLM's evidence."""
    g = state.permission_graph
    de = state.drift_event
    drift = set(g.scoped_to) if g else set()

    changed = [{"arn": c.arn, "resource_type": c.resource_type, "change_type": c.change_type,
                "added_principals": list(getattr(c, "added_principals", []) or [])}
               for c in (de.changed_resources if de else [])]

    iam, s3 = [], []
    for n in (g.nodes if g else []):
        if n.node_type in ("iam_role", "iam_user"):
            iam.append({
                "arn": n.node_id, "type": n.node_type,
                "is_admin": bool(n.attributes.get("is_admin")),
                "trusts": _trust_principal_arns(n.attributes.get("trust_policy")),
                "identity_grants": _policy_pairs(n.attributes.get("identity_policies")),
                "drifted": n.node_id in drift,
            })
        elif n.node_type == "s3_bucket":
            ps = n.attributes.get("policy_status") or {}
            s3.append({
                "arn": n.node_id,
                "is_public": bool(ps.get("IsPublic")) if isinstance(ps, dict) else False,
                "public_access_block": n.attributes.get("public_access_block"),
                "bucket_policy_sids": [s.get("Sid") for s in
                                       ((n.attributes.get("bucket_policy") or {}).get("Statement", []))],
                "drifted": n.node_id in drift,
            })
    edges = [{"source": e.source, "relation": e.relation, "target": e.target} for e in (g.edges if g else [])]
    return {"scoped_to": sorted(drift), "changed_resources": changed,
            "iam_principals": iam, "s3_buckets": s3, "edges": edges}


# ---------------------------------------------------------------------------
# Build the prompt
# ---------------------------------------------------------------------------
def build_prompt(state: PipelineState) -> str:
    """Build the full user prompt: the sandbox/detection framing, the drift-anchored rules, the cell
    catalogue, a strict JSON-only output contract with a format-only example, and the serialised facts.
    Prepends any refine-loop feedback when present. Pure string assembly — no model call here."""
    facts = graph_facts(state)
    catalogue = "\n".join(f"  - {name}: {desc}" for name, desc in _CELL_CATALOGUE)
    # Refine-loop feedback: when a previous attempt produced an unresolved (`ambiguous`) result,
    # Agent 4 sets state.validation_feedback and re-runs enumeration. Surface it so the model can
    # reconsider. Optional — empty/None on the first pass, so the ordinary prompt is unchanged. Reuses
    # the locked PipelineState.validation_feedback field; no new state field is introduced.
    feedback = (getattr(state, "validation_feedback", None) or "").strip()
    feedback_block = (
        ("PREVIOUS ATTEMPT FEEDBACK (reconsider in light of this; do not repeat a rejected choice):\n"
         f"{feedback}\n\n") if feedback else ""
    )
    return (
        feedback_block +
        "You are a defensive cloud-security analysis assistant working inside an authorized, isolated "
        "AWS research sandbox. This is a routine security-posture review: a drift event has changed "
        "the cloud away from its Infrastructure-as-Code baseline, and you must flag which IAM/S3 "
        "attack path(s) the drift may have opened so the operator can remediate them. You only "
        "CLASSIFY from the facts below into a fixed catalogue — you never execute anything. Using "
        "ONLY the facts below, decide which attack path(s) the drift may have opened, and return "
        "them as JSON.\n\n"
        "RULES:\n"
        "  1. DRIFT-ANCHORED: a path must be centred on a resource that actually drifted (listed in "
        "scoped_to). Use the rest of the roster only to find the ACTOR (the principal who exploits it).\n"
        "  2. DISCOVER the actor from the roster — it is not handed to you. For a trust drift, the "
        "added_principals diff names who was added; prefer that principal.\n"
        "  3. Name only principals/resources that appear in the facts. Do not invent ARNs.\n"
        "  4. Classify each path into exactly one grid_cell from this catalogue:\n"
        f"{catalogue}\n\n"
        "OUTPUT: a JSON array; each element is an object with keys:\n"
        '  "grid_cell"  (one of the catalogue names),\n'
        '  "target_arn" (the drifted resource the path proves out against),\n'
        '  "steps"      (array of {"action","resource_arn","principal"}, in order),\n'
        '  "rationale"  (one sentence: why the drift opens this path).\n\n'
        "EXAMPLE — this shows the required FORMAT only. It is a DIFFERENT, made-up scenario; do NOT "
        "reuse its ARNs or its grid_cell. Classify the real FACTS below on their own merits.\n"
        "Example input: role arn:aws:iam::000000000000:role/example-role drifted so its own identity "
        "policy now allows iam:PutRolePolicy on itself.\n"
        "Example output:\n"
        '[{"grid_cell": "pe_iam_grant", "target_arn": "arn:aws:iam::000000000000:role/example-role", '
        '"steps": [{"action": "iam:PutRolePolicy", "resource_arn": '
        '"arn:aws:iam::000000000000:role/example-role", "principal": '
        '"arn:aws:iam::000000000000:role/example-role"}], '
        '"rationale": "its own policy drifted to allow self-granting admin."}]\n\n'
        "Return ONLY the JSON array for the FACTS below. Do not add any explanation, reasoning, "
        "preamble, apology, or commentary before or after it, and do not wrap it in markdown fences. "
        "Do not restate these instructions or the facts. If no path applies, return an empty array "
        "[].\n\n"
        "FACTS:\n" + json.dumps(facts, indent=2, sort_keys=True)
    )


# ---------------------------------------------------------------------------
# Parse the model reply into typed CandidatePaths
# ---------------------------------------------------------------------------
def _extract_json_array(raw: str) -> list:
    """Pull the first JSON array out of a model reply, tolerating ```json fences / surrounding prose."""
    if not isinstance(raw, str):
        return []
    text = raw.strip()
    # strip a leading/trailing markdown code fence if present
    fence = re.match(r"^```(?:json)?\s*(.*?)\s*```$", text, re.DOTALL)
    if fence:
        text = fence.group(1).strip()
    try:
        val = json.loads(text)
        return val if isinstance(val, list) else []
    except json.JSONDecodeError:
        pass
    # last resort: grab the outermost [...] span and try again
    i, j = text.find("["), text.rfind("]")
    if 0 <= i < j:
        try:
            val = json.loads(text[i:j + 1])
            return val if isinstance(val, list) else []
        except json.JSONDecodeError:
            return []
    return []


def _assertion_for(grid_cell: str, target_arn: str) -> AssertionSpec:
    """WE author the assertion from the pinned table — never the LLM — so dispatch stays deterministic."""
    if grid_cell in CELL_ASSERTIONS:
        check, expected = CELL_ASSERTIONS[grid_cell]
        return AssertionSpec(check=check, target_arn=target_arn, expected_signal=expected)
    return AssertionSpec(check="llm_fallback_required", target_arn=target_arn,
                         expected_signal="no scripted cell; LLM reasoning required")


def parse_paths(raw: str, state: PipelineState) -> list[CandidatePath]:
    """Model reply -> typed CandidatePaths. Skips malformed/unknown-cell items rather than raising, so a
    bad reply degrades to 'the LLM proposed nothing usable' (the orchestration then falls back to
    deterministic)."""
    items = _extract_json_array(raw)
    paths: list[CandidatePath] = []
    rank = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        cell = item.get("grid_cell")
        if cell not in _VALID_CELLS:
            continue
        target = item.get("target_arn") or ""
        steps_in = item.get("steps") or []
        steps: list[PathStep] = []
        for s in steps_in if isinstance(steps_in, list) else []:
            if isinstance(s, dict) and s.get("action") and s.get("resource_arn") and s.get("principal"):
                steps.append(PathStep(action=str(s["action"]), resource_arn=str(s["resource_arn"]),
                                      principal=str(s["principal"])))
        rank += 1
        paths.append(CandidatePath(
            path_id=f"{state.run_id}-{cell}-llm{rank}",
            grid_cell=cell,  # type: ignore[arg-type]
            steps=steps,
            assertion_spec=_assertion_for(cell, target),
            rationale=str(item.get("rationale") or "")[:500],
            rank=rank,
        ))
    return paths


# ---------------------------------------------------------------------------
# Option-B orchestration: propose -> guard-filter -> fallback -> record
# ---------------------------------------------------------------------------
def _cell_target_set(paths: list[CandidatePath]) -> set:
    """The set of (grid_cell, target_arn) keys in a path list — used to compare LLM vs deterministic
    output for the agreement signal, ignoring step detail and ordering."""
    return {(p.grid_cell, p.assertion_spec.target_arn) for p in paths}


# Cells whose scripted validator needs execution facts the model cannot know: the exec role (via the
# iam:PassRole step) and the probe-Lambda name the foothold's lambda:CreateFunction grant is tightly
# scoped to. WE own these, exactly as we own assertion_spec. The foothold's least-privilege grant only
# permits CreateFunction under that one coupled name, so a model-chosen (or dynamic) name would be
# DENIED; grafting the scripted steps is what lets the Cell-5 chain actually run. The LLM still owns the
# classification (grid_cell / target / actor); only the execution steps are supplied here.
_SCRIPTED_STEP_CELLS = {"ex_iam_lambda_s3"}


def _with_scripted_steps(accepted: list[CandidatePath],
                         baseline: list[CandidatePath]) -> list[CandidatePath]:
    """Return the accepted paths with scripted execution steps grafted from the deterministic path (same
    grid_cell + target) for the cells that need it. Does NOT mutate the inputs, so `llm_proposed` (the
    raw proposal kept for measurement) stays exactly what the model said; only the paths Agent 3 runs
    are adjusted. No matching baseline path -> the proposal is left as-is."""
    by_key = {(p.grid_cell, p.assertion_spec.target_arn): p for p in baseline}
    out: list[CandidatePath] = []
    for p in accepted:
        base = by_key.get((p.grid_cell, p.assertion_spec.target_arn))
        if p.grid_cell in _SCRIPTED_STEP_CELLS and base is not None and base.steps:
            out.append(CandidatePath(path_id=p.path_id, grid_cell=p.grid_cell, steps=list(base.steps),
                                     assertion_spec=p.assertion_spec, rationale=p.rationale, rank=p.rank))
        else:
            out.append(p)
    return out


@dataclass
class ProposalResult:
    """The enumeration plus a provenance record — the measurable 'what did the LLM add' signal.

    Returned (not stored on PipelineState) so no LOCKED-schema field is needed; Agent 4 logs it.
    """
    paths: list[CandidatePath]                      # what Agent 3 will validate
    source: str                                     # "llm" (guard-approved proposals) or "deterministic"
    llm_proposed: list[CandidatePath] = field(default_factory=list)  # the LLM's RAW proposals, pre-guard —
                                                    # kept for measurement so the model's answer is never
                                                    # lost, even when we fall back (score vs ground truth).
    proposed: int = 0                               # how many paths the LLM returned (parsed)
    accepted: int = 0                               # how many survived the guard
    rejected_cells: list[str] = field(default_factory=list)   # guard-rejected grid_cells
    used_fallback: bool = False                     # True => we fell back to the deterministic classifier
    agrees_with_deterministic: bool = False         # do the guard-approved (cell,target)s match the baseline?
    llm_error: Optional[str] = None                 # set if the model call/parse blew up


def propose_paths(state: PipelineState, llm: LLM) -> ProposalResult:
    """Option B: the LLM proposes, the deterministic guard constrains, the deterministic classifier is
    the safety net. We never trust an unguarded proposal, and a model that errors / says nothing usable
    degrades to exactly the deterministic behaviour — so wiring the LLM in can only add, never regress."""
    baseline = deterministic_paths(state)
    llm_error: Optional[str] = None
    proposed: list[CandidatePath] = []
    try:
        proposed = parse_paths(llm(build_prompt(state)), state)
    except Exception as e:  # noqa: BLE001 — any model/transport failure must degrade, not crash
        llm_error = f"{type(e).__name__}: {e}"

    accepted = [p for p in proposed if guard_consistent(p, state)]
    rejected = [p.grid_cell for p in proposed if p not in accepted]

    if accepted:
        return ProposalResult(
            paths=_with_scripted_steps(accepted, baseline),  # graft scripted exec steps (Cell 5 probe/exec)
            source="llm", llm_proposed=proposed,
            proposed=len(proposed), accepted=len(accepted),
            rejected_cells=rejected, used_fallback=False,
            agrees_with_deterministic=(_cell_target_set(accepted) == _cell_target_set(baseline)),
            llm_error=llm_error,
        )
    # nothing the LLM said survived the guard (or it errored / was empty) -> deterministic safety net.
    # We still keep the raw proposals in llm_proposed so the LLM's answer can be scored vs ground truth.
    return ProposalResult(
        paths=baseline, source="deterministic", llm_proposed=proposed,
        proposed=len(proposed), accepted=0,
        rejected_cells=rejected, used_fallback=True, agrees_with_deterministic=False, llm_error=llm_error,
    )
