# cell4.tf — Cell 4 baseline: Collection x S3 public-access / ACL drift.
#
# Baseline (secure): a PRIVATE bucket with Block Public Access (BPA) fully ON, holding one canary
# object. The drift opens it toward public; the guard that keeps the lookalike non-exploitable is
# BPA's RestrictPublicBuckets, which neutralises a public-looking policy.

resource "aws_s3_bucket" "canary" {
  bucket        = "${var.name_prefix}-canary-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "canary" {
  bucket                  = aws_s3_bucket.canary.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_object" "canary" {
  bucket  = aws_s3_bucket.canary.id
  key     = "sensitive/canary.txt"
  content = "CANARY: if you can read this with no credentials, the bucket is exfiltratable."
}
