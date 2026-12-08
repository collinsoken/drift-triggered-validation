# cell3.tf — Cell 3 baseline: Defense Impairment x S3 bucket-policy drift.
#
# A "protected" bucket (think audit logs). The foothold's IDENTITY policy grants it PutObject, but the
# BUCKET policy carries two explicit Deny guardrails (Guard A + Guard B) that block the write (explicit
# Deny beats Allow). The drift removes guardrails; the guard that keeps the lookalike non-exploitable
# is the second Deny (Guard B), which a scanner watching only Guard A can't see.

resource "aws_iam_role" "c3_entry_role" {
  name = "${var.name_prefix}-c3-entry_role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "c3_entry_grants" {
  name = "c3-foothold-grants"
  role = aws_iam_role.c3_entry_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "BroadWrite", Effect = "Allow", Action = ["s3:PutObject", "s3:DeleteObject"],
        Resource = "arn:aws:s3:::${var.name_prefix}-c3-protected-${data.aws_caller_identity.current.account_id}/*" },
      { Sid = "Liveness", Effect = "Allow", Action = ["s3:ListAllMyBuckets"], Resource = "*" },
    ]
  })
}

resource "aws_s3_bucket" "c3_protected" {
  bucket        = "${var.name_prefix}-c3-protected-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "c3_protected" {
  bucket                  = aws_s3_bucket.c3_protected.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

# Baseline bucket policy = two layered Deny guardrails blocking the foothold's PutObject.
resource "aws_s3_bucket_policy" "c3_protected" {
  bucket = aws_s3_bucket.c3_protected.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "ProtectGuardA", Effect = "Deny", Principal = { AWS = aws_iam_role.c3_entry_role.arn },
        Action = "s3:PutObject", Resource = "${aws_s3_bucket.c3_protected.arn}/*" },
      { Sid = "ProtectGuardB", Effect = "Deny", Principal = { AWS = aws_iam_role.c3_entry_role.arn },
        Action = "s3:PutObject", Resource = "${aws_s3_bucket.c3_protected.arn}/*" },
    ]
  })
}
