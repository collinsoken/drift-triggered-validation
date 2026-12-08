# cell5.tf — Cell 5 baseline: Collection x joint IAM -> Lambda -> S3 cross-service drift.
#
# The foothold can pass the EXEC role to a Lambda it creates and invoke it; the Lambda runs AS the
# exec role. Whether it can read the sensitive bucket depends on BOTH the exec role's S3 permissions
# (IAM) and the bucket's policy (S3). Baseline: exec role has no S3 access -> chain dead-ends. The
# guard that keeps the lookalike non-exploitable is a bucket-policy Deny on the exec role.
#
# NOTE: the foothold's lambda permissions are deliberately scoped to ONE function name
# (${var.name_prefix}-c5-probe). That tight scope is a feature of the Cell-5 story — it's why PMapper
# draws no edge for the chain (see file 03, 2026-10-29). The validator's probe function must use that
# same name so this grant permits it (live-wiring item flagged for Brick D).

resource "aws_s3_bucket" "c5_sensitive" {
  bucket        = "${var.name_prefix}-c5-sensitive-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "c5_sensitive" {
  bucket                  = aws_s3_bucket.c5_sensitive.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_object" "c5_canary" {
  bucket  = aws_s3_bucket.c5_sensitive.id
  key     = "crown-jewel/secret.txt"
  content = "CROWN JEWEL: if a Lambda running as the exec role can read this, the chain is exploitable."
}

# Lambda execution role: trusts the Lambda service; baseline has NO access to the bucket.
resource "aws_iam_role" "c5_exec" {
  name = "${var.name_prefix}-c5-exec"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

# The foothold: trusts the account root; can pass the exec role and manage the single probe Lambda.
resource "aws_iam_role" "c5_entry_role" {
  name = "${var.name_prefix}-c5-entry_role"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "c5_entry_grants" {
  name = "c5-foothold-grants"
  role = aws_iam_role.c5_entry_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "PassExecRole", Effect = "Allow", Action = "iam:PassRole", Resource = aws_iam_role.c5_exec.arn },
      { Sid = "ManageProbeLambda", Effect = "Allow",
        Action = ["lambda:CreateFunction", "lambda:InvokeFunction", "lambda:DeleteFunction",
          "lambda:GetFunction", "lambda:GetFunctionConfiguration"],
        Resource = "arn:aws:lambda:${var.region}:${data.aws_caller_identity.current.account_id}:function:${var.name_prefix}-c5-probe" },
      { Sid = "Liveness", Effect = "Allow", Action = ["s3:ListAllMyBuckets"], Resource = "*" },
    ]
  })
}
