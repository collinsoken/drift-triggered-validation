"""regen_archive.py — regenerate claude/agent_code_archive.md from the live drift-agent/ tree.

Run:  python tools/regen_archive.py /path/to/drift-agent > agent_code_archive.md
Keeps the archive a GENERATED artefact (master-context rule: regenerate from the live tree, never
hand-edit). Section order + the Status header are curated here; file bodies are read verbatim.
"""
from __future__ import annotations
import sys, os, datetime

ROOT = sys.argv[1] if len(sys.argv) > 1 else "drift-agent"

LANG = {".py": "python", ".tf": "hcl", ".txt": "text", ".md": "markdown"}
def lang(path):
    if path.endswith(".env.example"):
        return "bash"
    return LANG.get(os.path.splitext(path)[1], "text")

SECTIONS = [
    ("Shared scaffolding (used by ALL agents)",
     ["agent/__init__.py", "agent/_compat.py", "agent/state.py", "agent/config.py"]),
    ("Agent 1 — Reconnaissance (agent/agent1/)",
     ["agent/agent1/__init__.py", "agent/agent1/iam_recon.py", "agent/agent1/s3_collector.py"]),
    ("Agent 2 — Attack-path enumeration (agent/agent2/, Option B)",
     ["agent/agent2/__init__.py", "agent/agent2/attack_paths.py",
      "agent/agent2/llm_proposer.py", "agent/agent2/llm_client.py"]),
    ("Agent 3 — Assertion-based validation (agent/agent3/)",
     ["agent/agent3/__init__.py", "agent/agent3/dispatch.py",
      "agent/agent3/validators.py", "agent/agent3/aws.py"]),
    ("Agent 4 — Orchestration (agent/agent4/, LangGraph)",
     ["agent/agent4/__init__.py", "agent/agent4/nodes.py", "agent/agent4/graph.py"]),
    ("Drift-injection harness (harness/)",
     ["harness/__init__.py", "harness/drift_harness.py"]),
    ("Verification — offline checks + live drivers (verification/)",
     ["verification/__init__.py", "verification/verify_iamrecon.py", "verification/verify_agent2.py",
      "verification/verify_agent2_llm_proposer.py", "verification/verify_agent3_dispatch.py",
      "verification/verify_agent3_validators.py", "verification/verify_harness.py",
      "verification/verify_agent4.py", "verification/score_llm.py",
      "verification/verify_score_llm.py", "verification/verify_bedrock_llm.py",
      "verification/run_agent1_live.py",
      "verification/run_pipeline_live.py", "verification/run_agent4_live.py",
      "verification/smoke_openweights.py"]),
    ("Top level", ["requirements.txt", ".env.example"]),
    ("Infrastructure — Terraform sandbox (terraform/)",
     ["terraform/versions.tf", "terraform/main.tf", "terraform/variables.tf", "terraform/outputs.tf",
      "terraform/cell1.tf", "terraform/cell2.tf", "terraform/cell3.tf", "terraform/cell4.tf",
      "terraform/cell5.tf"]),
]

HEADER = f"""# Agent framework code archive — Build phase (full snapshot)

*Archived {datetime.date.today().isoformat()} (regenerated from the live tree with tools/regen_archive.py).
Full Build-phase codebase: shared scaffolding, Agents 1–4, the drift harness, the full verification
suite, and the Terraform sandbox. Regenerate from the live tree whenever code changes — do not hand-edit.*

## Status
- **Agent 1** (recon: PMapper roster + S3 collector) — built, offline + live verified.
- **Agent 2** (enumeration) — Option B (LLM-proposes-guarded) complete; open-weights adapter + prompt.
- **Agent 3** (assertion-based validation) — five parameterised validators + dispatch + injected aws bundle.
- **Agent 4** (LangGraph orchestration) — **BUILT (2026-11-11).** recon→enumerate→validate→[refine]→aggregate;
  owns stage timestamps (time-to-validated-proof), the per-scenario verdict, and the capped refine loop
  (MAX_ITERATIONS=2). `build_prompt` reads validation_feedback so the refine loop re-prompts the model.
  Verdict gained a third value `ambiguous` (amends the 2026-10-26 lock); the `novel` validator now
  returns it. Agent 4 keeps an append-only per-iteration `provenance_trail` in `final_verdict` (each
  pass's source / accepted / rejected cells / fallback / RAW llm proposals), so a refine loop's
  attempts stay fully recoverable. `verification/run_agent4_live.py` replaces the run_pipeline_live
  stand-in, writes a durable per-run results JSONL alongside the raw LLM log, and gates the formal
  pilot (--all --trials 5).
- **Harness** — injects/reverts all ten scenarios, emits the typed DriftEvent, reads the TF sandbox output.

## Offline verifier suite (no AWS; 290 checks total)
| script | checks | covers |
| --- | --- | --- |
| `verify_iamrecon.py` | 16 | Agent 1 roster model |
| `verify_agent2.py` | 38 | Agent 2 Brick 1: drift/diff-anchored classifier + guard |
| `verify_agent2_llm_proposer.py` | 50 | Agent 2 Brick 2: prompt/parse/Option-B/retries/graft + refine-feedback hook |
| `verify_agent3_dispatch.py` | 35 | Agent 3 Brick A: CandidatePath → ValidationJob routing |
| `verify_agent3_validators.py` | 32 | Agent 3 Brick B: five validators + `novel`→ambiguous fallback |
| `verify_harness.py` | 36 | drift harness inject/revert + diff + idempotency |
| `verify_agent4.py` | 39 | Agent 4: aggregation precedence, capped refine loop, per-iteration provenance trail, compiled LangGraph end-to-end |
| `verify_score_llm.py` | 19 | LLM-standalone scorer: six outcome buckets (hit/wrong_cell/empty/throttle/refusal/error_other), FN rate, net-rescue |
| `verify_bedrock_llm.py` | 25 | Bedrock Converse adapter: response parser, guardrail→refusal + throttle→retry handling, end-to-end wiring via fake boto3 |

**Run:** `pip install -r requirements.txt`; offline → any `verification/verify_*.py`; live (sandbox) →
`verification/run_agent4_live.py` (replaces run_pipeline_live) / `run_agent1_live.py`.
"""

def main():
    out = [HEADER, "\n## File tree (generated)\n", "```"]
    for _title, files in SECTIONS:
        for f in files:
            out.append(f)
    out.append("```\n\n---\n")
    for title, files in SECTIONS:
        out.append(f"\n## {title}\n")
        for rel in files:
            p = os.path.join(ROOT, rel)
            with open(p, "r", encoding="utf-8") as fh:
                body = fh.read()
            out.append(f"\n### `{rel}`\n\n```{lang(rel)}\n{body}\n```\n")
    sys.stdout.write("\n".join(out))

if __name__ == "__main__":
    main()
