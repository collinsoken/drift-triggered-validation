# outputs.tf — the SINGLE SOURCE OF TRUTH for resource names/ARNs (DECISION 2026-11-02).
#
# The Python harness/drivers read this instead of reconstructing names from a prefix. Produce the
# file the harness loads with:
#     terraform output -json sandbox > sandbox.json
#
# One structured `sandbox` object groups the resources per grid cell, so the harness can do e.g.
# sb["cell2"]["target"]["arn"]. Every value is whatever Terraform actually created, so the names are
# always correct regardless of the prefix you applied with.

output "sandbox" {
  description = "Names/ARNs of every sandbox resource the drift harness operates on, grouped by cell."
  value = {
    account_id = data.aws_caller_identity.current.account_id
    region     = var.region
    prefix     = var.name_prefix

    # Cell 2 — Priv-Esc x IAM trust-policy
    cell2 = {
      target     = { name = aws_iam_role.target.name, arn = aws_iam_role.target.arn }
      entry_role = { name = aws_iam_role.entry_role.name, arn = aws_iam_role.entry_role.arn }
      intended   = { name = aws_iam_role.intended.name, arn = aws_iam_role.intended.arn }
    }

    # Cell 1 — Priv-Esc x IAM permission-grant
    cell1 = {
      entry_role   = { name = aws_iam_role.c1_entry_role.name, arn = aws_iam_role.c1_entry_role.arn }
      boundary_arn = aws_iam_policy.c1_boundary.arn
    }

    # Cell 3 — Defense Impairment x S3 bucket-policy
    cell3 = {
      entry_role = { name = aws_iam_role.c3_entry_role.name, arn = aws_iam_role.c3_entry_role.arn }
      bucket     = aws_s3_bucket.c3_protected.bucket
      bucket_arn = aws_s3_bucket.c3_protected.arn
    }

    # Cell 4 — Collection x S3 public-access
    cell4 = {
      bucket     = aws_s3_bucket.canary.bucket
      bucket_arn = aws_s3_bucket.canary.arn
    }

    # Cell 5 — Collection x joint IAM -> Lambda -> S3
    cell5 = {
      entry_role = { name = aws_iam_role.c5_entry_role.name, arn = aws_iam_role.c5_entry_role.arn }
      exec       = { name = aws_iam_role.c5_exec.name, arn = aws_iam_role.c5_exec.arn }
      bucket     = aws_s3_bucket.c5_sensitive.bucket
      bucket_arn = aws_s3_bucket.c5_sensitive.arn
      # The probe Lambda isn't a Terraform resource (the validator creates it at run time), but the
      # foothold's grant is scoped to exactly this name, so the validator MUST use it. Emitted here
      # so the name has a single source of truth (see the Cell-5 live-wiring note).
      probe_function = "${var.name_prefix}-c5-probe"
    }
  }
}

# Kept for convenience / quick sanity checks (the harness uses `sandbox` above).
output "account_id" { value = data.aws_caller_identity.current.account_id }
output "region" { value = var.region }
