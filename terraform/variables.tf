# variables.tf — Build-phase knobs for the sandbox baseline.
#
# Changes from the Setup demo (DECISION 2026-11-01, file 03):
#   - name_prefix default is now "drift-sandbox" (was "drift-demo"). It stays a variable, so a
#     rename is a one-line change here; every resource name is built from it. Keep it identical to
#     DRIFT_PREFIX in the Python side (agent/config.py) so the harness and the baseline agree.
#   - external_id_secret has NO default any more (the demo shipped a literal). It is required and
#     marked sensitive; supply it at apply time, e.g. `export TF_VAR_external_id_secret=...`, using
#     the SAME value as the Python side's DRIFT_EXTERNAL_ID. No secret lives in the repo.

variable "region" {
  description = "AWS region. IAM is global; STS uses the global endpoint. Any region works. Keep equal to DRIFT_REGION on the Python side."
  type        = string
  default     = "us-east-1"
}

variable "name_prefix" {
  description = "Prefix for all sandbox resource names. The Python side reconstructs names from the same prefix (agent/config.py DRIFT_PREFIX), so if you change it here, change it there too."
  type        = string
  default     = "drift-sandbox"
}

variable "external_id_secret" {
  description = "The cross-account ExternalId the baseline uses to scope the legitimate 'intended' trust (the AWS-recommended secure cross-account pattern), which the non-exploitable lookalike drift re-uses as its guard. REQUIRED and secret: pass it via TF_VAR_external_id_secret (or a non-committed *.tfvars), matching DRIFT_EXTERNAL_ID on the Python side. No default on purpose — no secret in the repo."
  type        = string
  sensitive   = true
  # no default: Terraform will require it at plan/apply time.
}
