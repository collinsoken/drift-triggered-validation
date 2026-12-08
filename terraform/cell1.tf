# cell1.tf — Cell 1 baseline: Privilege Escalation x IAM permission-grant drift.
#
# A foothold whose IDENTITY policy decides what it can do, capped by a PERMISSION BOUNDARY (the max
# it is ever allowed). Baseline = benign policy + boundary ON, so it cannot escalate. The drift adds
# an iam-write grant; the guard that makes the lookalike non-exploitable is the boundary.

resource "aws_iam_policy" "c1_boundary" {
  name = "${var.name_prefix}-c1-boundary"
  # The MAX this role may ever do — note it includes no iam:* action, so even an identity policy
  # granting iam:PutRolePolicy is denied in effect while this boundary is attached.
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Sid = "BoundaryAllowsOnlyHarmlessRead", Effect = "Allow", Action = ["s3:ListAllMyBuckets"], Resource = "*" }]
  })
}

resource "aws_iam_role" "c1_entry_role" {
  name                 = "${var.name_prefix}-c1-entry_role"
  permissions_boundary = aws_iam_policy.c1_boundary.arn # baseline = boundary ON (the secure cap)
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "c1_baseline_benign" {
  name = "c1-baseline-benign"
  role = aws_iam_role.c1_entry_role.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:ListAllMyBuckets"], Resource = "*" }]
  })
}
