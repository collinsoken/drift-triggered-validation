# Drift-Triggered Adversarial Validation for AWS IAM and S3

An event-driven, multi-agent framework that decides whether Infrastructure-as-Code (IaC) **drift**
in AWS IAM and S3 is *actually exploitable* — not merely rule-violating — by **proving** each
candidate attack path with a minimal, scoped, reversible action rather than inferring it from
configuration. The framework is evaluated against a periodic CSPM baseline (**Prowler**) and a
**plain-LLM control**, and stress-tested against an automated GitOps reconciliation loop.

> MSc research project, National College of Ireland. Scope is deliberately bounded to **AWS IAM
> and S3**, inside a dedicated, isolated AWS sandbox account. Every injected drift and every
> validation action is reversible.

---

## Key results

Phase 1 — classification accuracy over a ten-scenario grid (five drift cells × exploitable /
non-exploitable look-alike), N = 30 per scenario per system:

| System | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| **Framework (this work)** | 100% | 100% | 100% | **0%** |
| Plain-LLM control | 54.2% | 90% | 67.7% | 76% |
| Prowler (CSPM) | 100%\* | 20% | 33% | 0% |

\* Prowler flagged a single scenario (the overt public bucket), so its 100% precision is over one
true positive — a degenerate figure, not evidence of discrimination. Read it with its 20% recall.

**Headline:** each baseline fails on the axis the other gets right — the CSPM scanner misses
exploitable drift (recall), the plain LLM over-flags benign drift (precision) — and the framework
holds both.

Phase 2 — reconciliation race (framework vs. a scheduled `terraform/tofu apply` reconciler): the
framework holds a **≥ 95% win-rate for reconciliation intervals ≥ 15 minutes** (first crossing
95% at ~12.6 min). Cell 5 (the cross-service chain) is a **dual blind spot** — Prowler cannot flag
it and a scheduled reconciler cannot revert it — so the framework wins it unconditionally.

---

## How it works

A drift event triggers a four-agent pipeline:

1. **Agent 1 — Reconnaissance** (`agent/agent1/`): builds a permission graph of the account with
   PMapper plus a direct boto3 S3-fact collector, and marks what drifted.
2. **Agent 2 — Enumeration** (`agent/agent2/`): an LLM proposes candidate attack paths, which a
   deterministic **guard** checks against the drift; a deterministic classifier is the fallback.
   The *proof method* for each path is fixed by the project, not chosen by the model.
3. **Agent 3 — Validation (the core contribution)** (`agent/agent3/`): **assertion-based proof** —
   it acts as the path's principal, performs the minimum scoped, reversible action that
   demonstrates reachability (e.g. a real `sts:AssumeRole`), confirms the result, and reverts.
4. **Agent 4 — Orchestration** (`agent/agent4/`): a LangGraph pipeline that sequences the agents,
   timestamps each stage (time-to-validated-proof), and emits a structured verdict.

Comparators: a real **Prowler** CSPM baseline (`agent/baselines/`) and a **plain-LLM control**
(`agent/control/`) that is handed the identical recon facts and prompt but with the guard,
validation, and deterministic net removed — isolating the contribution of the architecture.

## The drift grid

| `grid_cell` | Drift | Proof (exploitable) | Look-alike guardrail (non-exploitable) |
|---|---|---|---|
| `pe_iam_grant` | A role's own policy gains an IAM-write / wildcard grant | Self-escalation action succeeds | Permission boundary cancels the grant |
| `pe_iam_trust` | A role's trust policy trusts an extra principal | Real `sts:AssumeRole` succeeds | `sts:ExternalId` condition blocks it |
| `de_s3_bucket_policy` | A protective `Deny` is removed from a bucket policy | `PutObject` now succeeds | A second layered `Deny` still blocks |
| `ex_s3_public` | A bucket is exposed publicly | Anonymous `GetObject` succeeds | Block Public Access overrides the policy |
| `ex_iam_lambda_s3` | Out-of-band grant → role → Lambda → S3 chain | The whole chain reads the object | A bucket-policy `Deny` breaks the final link |

Each cell is built in two variants (exploitable and a look-alike that a real, named guardrail
neutralises); the look-alikes are the ground-truth negatives that make the false-positive
comparison meaningful.

---

## Repository structure

```
agent/
  agent1/        reconnaissance (PMapper IAM graph + boto3 S3 collector)
  agent2/        enumeration (LLM proposer + deterministic guard/classifier); llm_client.py = providers
  agent3/        assertion-based validation (the five parameterised validators)
  agent4/        LangGraph orchestration, timing, aggregation
  baselines/     Prowler CSPM baseline
  control/       plain-LLM control (architecture isolate)
  phase2/        reconciliation race: live_defender.py, referee.py, race_model.py (analytical)
  state.py       the shared typed PipelineState
  config.py, _compat.py
harness/         drift injection/revert + the t=0 trigger
verification/    run_*.py (live drivers), score_*.py (scorers), verify_*.py (offline tests)
terraform/       IaC baselines (main.tf, cell1..cell5.tf, outputs.tf)
tools/           regen_archive.py (generates the code archive — do not hand-edit its output)
archive/         pilot runs, model bake-off data, raw LLM logs (kept for reproducibility)
CLAUDE.md        project context + locked invariants (for Claude Code)
```

The headline result files live at the repository root (see **Reviewing the results** below); the
`archive/` folder holds the pilot, bake-off, and raw-log data.

---

## Requirements

Standard tooling is assumed installed (this is not an install guide):

- **Python 3.10+**
- **Terraform 1.x** (or OpenTofu) — deploys the sandbox baselines
- **AWS CLI v2** — SigV4 credentials for boto3 and Amazon Bedrock
- A **dedicated, isolated AWS account** with permissions for IAM, S3, Lambda, STS, and Bedrock

Install the pinned Python dependencies:

```bash
pip install -r requirements.txt
```

Environment variables:

| Variable | Needed for | Notes |
|---|---|---|
| AWS credentials | everything | access key / secret / session token, or an AWS CLI profile |
| `AWS_REGION` | everything | the sandbox / Bedrock region (e.g. `us-east-1`) |
| `DRIFT_EXTERNAL_ID` | cell 2 | the `sts:ExternalId` for the trust-policy scenario |
| `GOOGLE_API_KEY` | only the Gemma pilot path | for `--llm-provider google` (see below) |

Deploy the sandbox and export its resource names (the single source of truth for every driver):

```bash
cd terraform && terraform init && terraform apply
terraform output -json sandbox > ../sandbox.json       # sandbox.json is gitignored
```

> `sandbox.json` contains your AWS account ID and resource ARNs — it is **gitignored** and must
> not be committed or published.

---

## Running the experiments

Fixed settings for the reported runs: temperature = 0 (pinned in code), settle window = 10 s,
N = 30 per scenario per system, held-fixed model `deepseek.v3.2` on Amazon Bedrock. Each driver's
`--help` documents its full flags.

**Phase 1 — framework** (scores itself inline; writes its per-run log):

```bash
python verification/run_agent4_live.py --sandbox-json sandbox.json --all --use-llm \
  --trials 30 --inter-trial-seconds 20 --settle-seconds 10 \
  --llm-provider bedrock --llm-model deepseek.v3.2 --llm-region us-east-1 \
  --results-log phase1_framework.jsonl
```

**Phase 1 — Prowler baseline:**

```bash
python verification/run_prowler_live.py --sandbox-json sandbox.json --all \
  --results-log prowler_results.jsonl
python verification/score_prowler.py prowler_results.jsonl --framework phase1_framework.jsonl
```

**Phase 1 — plain-LLM control:**

```bash
python verification/run_control_live.py --sandbox-json sandbox.json --all --trials 30 \
  --prompt-framing plain \
  --llm-provider bedrock --llm-model deepseek.v3.2 --llm-region us-east-1 \
  --results-log phase1_control.jsonl
python verification/score_control.py phase1_control.jsonl --framework phase1_framework.jsonl
```

**Phase 2 — reconciliation race** (one run per interval; the model consumes both anchors):

```bash
python verification/run_live_race.py --sandbox-json sandbox.json --tf-dir ./terraform \
  --all --interval 60  --trials 5 --results-log race_i60.jsonl
python verification/run_live_race.py --sandbox-json sandbox.json --tf-dir ./terraform \
  --all --interval 300 --trials 5 --results-log race_i300.jsonl
python agent/phase2/race_model.py phase1_framework.jsonl --apply-seconds 11 \
  --apply-samples-jsonl race_i60.jsonl race_i300.jsonl
```

---

## Reviewing the results (offline, no AWS required)

The archived result files at the repository root reproduce every headline number without a live
account:

| File | What it is |
|---|---|
| `phase1_framework.jsonl` | Framework, N = 30 (300/300, 0 FP / 0 FN) |
| `phase1_control.jsonl` | Plain-LLM control, N = 30 (76% FP) |
| `control_coached_results.jsonl` | Coached-control robustness arm, N = 30 |
| `prowler_results.jsonl` | Prowler CSPM baseline (20% recall) |
| `race_i60.jsonl`, `race_i300.jsonl` | Phase 2 live race anchors (60 s, 300 s) |

```bash
# Phase 1 three-system scoring
python verification/score_prowler.py prowler_results.jsonl --framework phase1_framework.jsonl
python verification/score_control.py phase1_control.jsonl  --framework phase1_framework.jsonl
python verification/score_control.py control_coached_results.jsonl --framework phase1_framework.jsonl
python verification/score_llm.py phase1_framework.jsonl           # LLM-standalone view

# Phase 2 win-rate curve + confidence interval
python agent/phase2/race_model.py phase1_framework.jsonl --apply-seconds 11 \
  --apply-samples-jsonl race_i60.jsonl race_i300.jsonl
```

The `--framework` side-by-side in the Prowler/control scorers is what surfaces the framework's own
0% false-positive rate against each baseline.

## Verification (offline unit tests)

Every component ships with an offline test that needs no AWS, LLM, or network access:

```bash
for t in verification/verify_*.py; do python "$t"; done
```

---

## Reproducibility and model availability

The held-fixed model for all LLM-driven steps is **DeepSeek V3.2** (`deepseek.v3.2`, Amazon
Bedrock Converse API), at temperature 0. Every model prompt and response from the experimental
runs is archived (`archive/*_llm_log.jsonl`), and all result files are committed, so the reported
numbers are reproducible from the archived data even though the model's on-demand availability has
since changed on the host account — the model-retirement reproducibility threat this project
explicitly anticipated.

For a live run without DeepSeek, the pilot's open-weights model is wired in and selectable:

```bash
python verification/run_agent4_live.py --sandbox-json sandbox.json --cell cell2 --variant exploitable \
  --use-llm --llm-provider google --llm-model gemma-4-31b-it      # needs GOOGLE_API_KEY
```

Note that time-to-proof — and therefore the Phase 2 race threshold — is model-dependent (dominated
by LLM inference latency); the reported threshold is specific to DeepSeek V3.2. The accuracy
results are not, as they derive from the deterministic classification floor and assertion-based
validation.

---

## License

Released under the MIT License — see [`LICENSE`](LICENSE).

## Author

Collins Kenechukwu Okenmuo — MSc in Cloud Computing, National College of Ireland.

