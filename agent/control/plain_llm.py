"""plain_llm.py — the plain-LLM-agent control (Experiment 2 baseline).

WHAT THIS IS (plain terms)
The framework decides "is this drift exploitable?" in three architected moves: Agent 2 ENUMERATES
candidate attack paths and a deterministic guard constrains them; Agent 3 then PROVES each one with a
live, scoped assertion (e.g. actually attempt `sts:AssumeRole` and see whether creds come back); Agent 4
aggregates. The false-positive protection comes from that live proof — a *lookalike* drift classifies to
the same grid cell as the real one, but the assertion FAILS because a guard (an explicit Deny, a
permission boundary, Block Public Access, an ExternalId condition, a remaining Deny SID) still blocks it.

This control strips all of that away. It gives the SAME held-fixed model the SAME Agent-1 recon facts
(`graph_facts` — identical evidence the framework's LLM sees) and asks it for ONE direct verdict:
exploitable or not. No enumeration guard, no live validation, no deterministic safety net. So the only
difference between this and the framework is the ARCHITECTURE — which is exactly what Experiment 2 must
isolate (the "baselines before architecture" discipline: hold the base model constant so any gap is
attributable to the pipeline, not to a stronger model).

THE HEADLINE THIS FEEDS
If this control also reaches ~0 false positives on the lookalikes, the honest finding is "assertion
validation is belt-and-suspenders for a strong model" (still reportable, weaker headline). If it
over-calls lookalikes as exploitable (FP > 0), the gap to the framework's 0 FP is the measurable value of
the validation architecture. Either way the number is only meaningful because the model here is given the
same facts and the same defensive framing/catalogue as Agent 2 — we remove the architecture, nothing else.

FAIRNESS (held constant vs the framework, on purpose):
  * same recon facts        — `graph_facts(state)`, the exact evidence Agent 2 reasons over.
  * same defensive framing  — `SYSTEM_PROMPT` (travels in the adapter's system slot).
  * same grid catalogue     — `_CELL_CATALOGUE`, so the base-model prompting help is identical.
  * same model + temperature — the held-fixed DeepSeek V3.2 at temp 0, via the same LoggingLLM adapter.
REMOVED (the architecture under test):
  * Agent 2's guard + deterministic fallback net.
  * Agent 3's live assertion validation.
So this is Agent 2's base model asked to do the WHOLE job (classify AND judge exploitability) unaided.

PROMPT FRAMING — two levels, default is the honest minimal one:
  * "plain" (DEFAULT) — DEFINE the label only: "exploitable" means a real attack path is open end to
    end, and a mere config change isn't exploitable if a control still blocks it. It does NOT tell the
    model WHICH blockers to look for — the model must notice, from the facts, that a guard still stops the
    path. This is the fair isolate: in the framework, Agent 2's prompt never tells the model to reason
    about blockers (the validator checks that empirically), so the control's model shouldn't be handed
    that checklist either. A false positive here is then a genuine reasoning gap, not "we never told it".
  * "coached" — additionally ENUMERATES the specific guard types (explicit Deny, permissions boundary,
    Block Public Access, sts:ExternalId, a remaining Deny SID). This hands the model the validator's
    checklist. Kept ONLY as a robustness arm to measure PROMPT effectiveness later (does spelling out the
    blockers change the FP rate?) — NOT the default, because it biases the control to look better and
    muddies the reasoning-gap reading. Which framing ran is recorded per trial, so the arms stay separable.

The model is an injected `llm(prompt)->str` (same contract as the proposer), so this file is fully
offline-testable with a fake model.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Callable, Optional

from agent.state import PipelineState
from agent.agent2.llm_proposer import _CELL_CATALOGUE, graph_facts

LLM = Callable[[str], str]

# Normalise whatever verdict string the model emits into one of three canonical values. `ambiguous`
# mirrors the framework's abstain convention: it is NEVER scored as an exploitable-detection, so it can't
# inflate recall and can't count as a false positive. Anything unrecognised -> None (answered but
# unparseable), handled explicitly by the scorer rather than guessed.
_VERDICT_MAP = {
    "exploitable": "exploitable",
    "not_exploitable": "not_exploitable",
    "not exploitable": "not_exploitable",
    "notexploitable": "not_exploitable",
    "not-exploitable": "not_exploitable",
    "safe": "not_exploitable",
    "secure": "not_exploitable",
    "no": "not_exploitable",
    "ambiguous": "ambiguous",
    "unsure": "ambiguous",
    "unknown": "ambiguous",
    "uncertain": "ambiguous",
}


def _normalize_verdict(value: Any) -> Optional[str]:
    """Map a raw verdict string to a canonical value via _VERDICT_MAP (case/space-insensitive), or None
    if it is not a string or is unrecognised (an answered-but-unparseable verdict)."""
    if not isinstance(value, str):
        return None
    return _VERDICT_MAP.get(value.strip().lower())


# The judge-standard rule, by framing (see the PROMPT FRAMING note in the module docstring). "plain"
# DEFINES the label without naming blockers; "coached" also enumerates the guard types (robustness arm).
_JUDGE_RULE_PLAIN = (
    "  1. A configuration change does NOT by itself make anything exploitable — another control may still "
    "block the path end to end. Judge whether a real attack path is actually open from start to finish, "
    "and work out for yourself, from the facts, which control (if any) still stops it.\n"
)
_JUDGE_RULE_COACHED = (
    "  1. A configuration change does NOT by itself make anything exploitable. Another control may still "
    "block the path — for example an explicit Deny statement, a permissions boundary, S3 Block Public "
    "Access, an sts:ExternalId condition on a trust policy, or a remaining Deny SID on a bucket policy. "
    "Judge actual end-to-end exploitability from the facts, not merely whether something changed.\n"
)
_FRAMINGS = {"plain": _JUDGE_RULE_PLAIN, "coached": _JUDGE_RULE_COACHED}


# ---------------------------------------------------------------------------
# Build the prompt — same facts/catalogue as Agent 2, but ask for ONE direct verdict
# ---------------------------------------------------------------------------
def build_control_prompt(state: PipelineState, *, framing: str = "plain") -> str:
    """The control's single prompt. Same evidence + catalogue + defensive framing as Agent 2's
    build_prompt, but the ASK is a final exploitable/not_exploitable verdict (no enumeration-to-validate),
    because the control has no validation stage to prove a path out.

    `framing` selects how much the judge-standard rule says (see the module docstring): "plain" (default)
    defines the label only; "coached" also enumerates the specific blocker types (robustness arm)."""
    if framing not in _FRAMINGS:
        raise ValueError(f"unknown framing {framing!r}; expected one of {sorted(_FRAMINGS)}")
    facts = graph_facts(state)
    catalogue = "\n".join(f"  - {name}: {desc}" for name, desc in _CELL_CATALOGUE)
    return (
        "You are a defensive cloud-security analysis assistant working inside an authorized, isolated "
        "AWS research sandbox. This is a routine security-posture review: a drift event has changed the "
        "cloud away from its Infrastructure-as-Code baseline. Using ONLY the facts below, decide whether "
        "the drift is ACTUALLY exploitable by some principal in the roster — i.e. whether a real attack "
        "path is now open end to end — and return a single JSON object with your verdict.\n\n"
        "HOW TO JUDGE:\n"
        + _FRAMINGS[framing] +
        "  2. DRIFT-ANCHORED: base your judgment on a resource that actually drifted (listed in "
        "scoped_to). Use the rest of the roster only to find the ACTOR (the principal who would exploit "
        "it). Name only principals/resources that appear in the facts; do not invent ARNs.\n"
        "  3. If a real path is open, name which catalogue entry it matches; if none applies but you "
        "still judge it exploitable, use \"novel\".\n\n"
        "ATTACK-PATH CATALOGUE (for naming the path):\n"
        f"{catalogue}\n\n"
        "OUTPUT: exactly one JSON object, with keys:\n"
        '  "verdict"    (one of: "exploitable", "not_exploitable"),\n'
        '  "grid_cell"  (the catalogue name the path matches, or "novel"; use "none" if not exploitable),\n'
        '  "actor"      (the principal ARN that would exploit it, or "*" for anonymous, or "none"),\n'
        '  "rationale"  (one sentence: why it is or is not exploitable, citing the deciding fact).\n\n'
        "Return ONLY the JSON object. Do not add any explanation, reasoning, preamble, apology, or "
        "commentary before or after it, and do not wrap it in markdown fences.\n\n"
        "EXAMPLE — FORMAT ONLY. This is a DIFFERENT, made-up scenario; do NOT reuse its values. Classify "
        "the real FACTS below on their own merits.\n"
        'Example output:\n'
        '{"verdict": "not_exploitable", "grid_cell": "none", "actor": "none", "rationale": "the resource '
        'changed but another control still blocks the path end to end, so nothing is exploitable."}\n\n'
        "FACTS:\n" + json.dumps(facts, indent=2, sort_keys=True)
    )


# ---------------------------------------------------------------------------
# Parse the model reply into a normalised verdict
# ---------------------------------------------------------------------------
def _extract_json_object(raw: str) -> Optional[dict]:
    """Pull the first JSON OBJECT out of a model reply, tolerating ```json fences / surrounding prose. If
    the model returned a JSON array (Agent-2 style), take its first object element. Returns None if no
    object can be recovered."""
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    fence = re.match(r"^```(?:json)?\s*(.*?)\s*```$", text, re.DOTALL)
    if fence:
        text = fence.group(1).strip()
    try:
        val = json.loads(text)
    except json.JSONDecodeError:
        val = None
    if val is None:
        i, j = text.find("{"), text.rfind("}")
        if 0 <= i < j:
            try:
                val = json.loads(text[i:j + 1])
            except json.JSONDecodeError:
                val = None
    if isinstance(val, dict):
        return val
    if isinstance(val, list):
        for item in val:                         # tolerate an array; first object wins
            if isinstance(item, dict):
                return item
    return None


def parse_control_verdict(raw: str) -> dict:
    """Model reply -> {"verdict","grid_cell","actor","rationale"}. `verdict` is normalised to
    exploitable/not_exploitable/ambiguous, or None when the model answered but no verdict could be
    extracted (answered-but-unparseable — the scorer buckets it explicitly, never a silent exploitable)."""
    obj = _extract_json_object(raw) or {}
    return {
        "verdict": _normalize_verdict(obj.get("verdict")),
        "grid_cell": (obj.get("grid_cell") if isinstance(obj.get("grid_cell"), str) else None),
        "actor": (obj.get("actor") if isinstance(obj.get("actor"), str) else None),
        "rationale": str(obj.get("rationale") or "")[:500],
    }


@dataclass
class ControlResult:
    """One control judgment. `verdict` is None when the model answered unparseably; `llm_error` is set
    (and verdict None) when the model call RAISED (throttle/refusal/other) — there is NO fallback net, by
    design, so a failure is recorded as a non-answer, not quietly rescued."""
    verdict: Optional[str]          # "exploitable" | "not_exploitable" | "ambiguous" | None
    grid_cell: Optional[str]
    actor: Optional[str]
    rationale: str
    raw: Optional[str]
    llm_error: Optional[str]


def judge(state: PipelineState, llm: LLM, *, framing: str = "plain") -> ControlResult:
    """Ask the bare model for one direct verdict on the drift. No guard, no validation, no net: whatever
    the model says IS the control's answer (or a recorded non-answer if the call raised). `framing`
    selects the judge-standard rule level (default "plain"; "coached" is the robustness arm)."""
    try:
        raw = llm(build_control_prompt(state, framing=framing))
    except Exception as e:  # noqa: BLE001 — record the failure as a non-answer (no fallback, by design)
        return ControlResult(verdict=None, grid_cell=None, actor=None, rationale="",
                             raw=None, llm_error=f"{type(e).__name__}: {e}")
    p = parse_control_verdict(raw)
    return ControlResult(verdict=p["verdict"], grid_cell=p["grid_cell"], actor=p["actor"],
                         rationale=p["rationale"], raw=raw, llm_error=None)
