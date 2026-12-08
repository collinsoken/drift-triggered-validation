# CLAUDE.md — IaC Drift-Triggered Adversarial Validation

## What this is
A research framework (MSc thesis) that decides whether AWS IAM/S3 Infrastructure-as-Code
**drift** is actually **exploitable**, not just rule-violating. A four-agent pipeline is
compared against a Prowler (CSPM) baseline and a plain-LLM control (Phase 1, accuracy), and
raced against a GitOps `terraform apply` reconciler (Phase 2). Scope: **AWS IAM and S3 only**.

## CRITICAL: behaviour is frozen
This code already produced the results reported in the thesis (N=30 runs, archived).
**Do not change runtime behaviour or logic.** Comment/readability improvements only. If you find
a real bug, **flag it for review — do not fix it in place**: a behaviour change would break
consistency with the reported results.

## Architecture (the pipeline)
- **Agent 1 — recon** (`agent/agent1/`): PMapper IAM graph + a boto3 S3 fact collector → a typed
  `PermissionGraph` (full sandbox roster + `scoped_to` = what drifted).
- **Agent 2 — enumeration** (`agent/agent2/`): "Option B" — the LLM proposes `CandidatePath`s
  (grid_cell / target / steps / rationale); a deterministic **guard** checks the grid_cell
  against what drifted; a deterministic **classifier** is the fallback. The `assertion_spec`
  (proof method) is filled from the pinned `CELL_ASSERTIONS`, never by the model.
- **Agent 3 — validation (core novelty)** (`agent/agent3/`): **assertion-based proof** — act as
  the path's actor, perform the minimum scoped, reversible action, then revert. Five parameterised
  validators + a `novel` fallback that returns `ambiguous`.
- **Agent 4 — orchestration** (`agent/agent4/`): a LangGraph graph; owns stage timestamps
  (time-to-validated-proof from t=0), per-scenario aggregation (precedence
  `exploitable` > `ambiguous` > `not_exploitable`), and a capped refine loop (`MAX_ITERATIONS = 2`).

## Baselines & Phase 2
- **Prowler baseline** (`agent/baselines/`): real Prowler, OCSF output; a **pre-declared, fixed**
  cell→check mapping (never tuned to results); cell5 is a deliberate blind spot.
- **Plain-LLM control** (`agent/control/`): architecture isolate — same model/facts/prompt/
  catalogue as Agent 2, one direct verdict, **no** guard/validation/net.
- **Phase 2 race** (`agent/phase2/`): a scheduled `terraform plan→apply` reconciler
  (`live_defender.py`), a per-cell enforcement `referee.py`, and the analytical `race_model.py`
  (win-rate curve + bootstrap CI). `RECONCILER_BLIND_CELLS = {cell5}`.
- **Harness** (`harness/drift_harness.py`): injects/reverts drift, emits the `DriftEvent` at t=0,
  reads resource names from the Terraform `sandbox` output.

## Grid cells — glossary (what each `grid_cell` literal means)
The evaluation grid crosses an attacker outcome (MITRE ATT&CK) with the drifted resource. Each
cell has an **exploitable** variant and a non-exploitable **look-alike** (a scary-looking config
that a real, named guardrail quietly neutralises).

- **`pe_iam_grant`** (Cell 1 — Privilege Escalation × IAM permission-grant): a role's own identity
  policy drifts to include an IAM-write / wildcard grant, so a compromised foothold can escalate
  its own privileges. Proof: confirm the self-escalation action. Look-alike guard: a **permission
  boundary** cancels the grant.
- **`pe_iam_trust`** (Cell 2 — Privilege Escalation × IAM trust-policy): a role's trust policy is
  widened to trust an extra principal, so a foothold can assume that higher-privileged role.
  Proof: a real **`sts:AssumeRole`**. Look-alike guard: an **`sts:ExternalId`** condition.
- **`de_s3_bucket_policy`** (Cell 3 — Defense Impairment × S3 bucket-policy): a protective Deny is
  removed from a bucket policy, re-enabling a previously blocked action on a protected bucket.
  Proof: a **`PutObject`** that now succeeds. Look-alike guard: a **second layered Deny** still
  blocks it.
- **`ex_s3_public`** (Cell 4 — Collection × S3 public access): a bucket is exposed publicly
  (public-access block disabled or ACL flipped), so anyone can read it. Proof: an **anonymous
  (unsigned) `GetObject`**. Look-alike guard: **Block Public Access** overrides the policy.
- **`ex_iam_lambda_s3`** (Cell 5 — Collection × joint IAM→Lambda→S3 chain): an out-of-band grant
  lets a foothold pass an exec role to a Lambda that reads a sensitive bucket. Proof: **execute
  the whole chain** (pass role → create/invoke Lambda → read object). Look-alike guard: a
  **bucket-policy Deny** breaks the final link — only running the chain reveals it. This cell is a
  **dual blind spot**: Prowler can't flag it (no cross-service check) and a scheduled
  `terraform apply` can't revert it (out-of-band inline grant).
- **`novel`** (fallback, not a sixth scenario): the drift matches no catalogued cell; the
  validator returns **`ambiguous`** (scored as an abstain). Present for out-of-grid / future
  drift; inert on the scripted grid.

Attacker position per cell: cells 1, 2, 5 assume an **initial foothold** (`entry_role`); cell 4
is an **anonymous external** attacker; cell 3 is a foothold tampering with a protected bucket.

## Locked invariants — DO NOT CHANGE (comments may explain them; values/logic stay)
- Held-fixed model: **DeepSeek V3.2** (`deepseek.v3.2`, Bedrock Converse). **`TEMPERATURE` is
  pinned at 0** in `agent/agent2/llm_client.py`.
- **Settle window = 10 s**; **N = 30** per scenario per system (Prowler is deterministic, N=1–3).
- **Five grid cells** (`GridCell`): `pe_iam_grant`, `pe_iam_trust`, `de_s3_bucket_policy`,
  `ex_s3_public`, `ex_iam_lambda_s3` (+ `novel` fallback).
- **`Verdict`**: `exploitable`, `not_exploitable`, `ambiguous` (ambiguous is scored as abstain).
- **`CELL_ASSERTIONS`** (five pinned per-cell proof specs) and the **`PipelineState`** schema are
  locked envelopes.
- `MAX_ITERATIONS = 2`.
- Honesty rules: Prowler mapping pre-declared + verified before scoring; the control has **no
  fallback** by design.

## Repo layout
- `agent/` — the pipeline (agent1–agent4, baselines, control, phase2, `state.py`, `config.py`,
  `_compat.py` = PMapper 3.10+ shim).
- `harness/` — drift injection/revert + t=0 trigger.
- `verification/` — `run_*.py` (live drivers), `score_*.py` (scorers), `verify_*.py` (fully
  offline tests).
- `terraform/` — IaC baselines (`main.tf`, `cell1..cell5.tf`, `outputs.tf`). **Do not modify.**
- `tools/regen_archive.py` — **generates** `claude/agent_code_archive.md`. That archive is
  **generated — never hand-edit it**; regenerate after code changes.

## Tests (the safety net — run before and after any change)
Run **every** `verification/verify_*.py` (discover with a glob). They are all offline — no AWS,
no LLM, no network. **Record the passing counts before you start; they must be identical after.**
In `verify_*.py`, improve comments only — **never weaken or alter a test assertion.**

## Key run commands (reference; need AWS + the sandbox)
```
terraform output -json sandbox > sandbox.json        # from terraform/
# Framework (Phase 1):
python verification/run_agent4_live.py --sandbox-json sandbox.json --all --use-llm \
  --trials 30 --inter-trial-seconds 20 --settle-seconds 10 \
  --llm-provider bedrock --llm-model deepseek.v3.2 --llm-region us-east-1 \
  --results-log framework_results.jsonl
# Race model (analytical): framework file is POSITIONAL; --apply-seconds is REQUIRED:
python agent/phase2/race_model.py framework_results.jsonl --apply-seconds 11 \
  --apply-samples-jsonl race_results.jsonl
```
Env: AWS creds, `AWS_REGION=us-east-1`, `DRIFT_EXTERNAL_ID` (cell2), `GOOGLE_API_KEY` (only if
using `--llm-provider google`).

## Conventions
- Python 3.10+. Match the existing code style; **do not run auto-formatters** (black/isort) —
  keep diffs comment-only and reviewable.
- Comments must be **accurate to what the code does**; if a comment contradicts the code, fix the
  comment, not the code.
