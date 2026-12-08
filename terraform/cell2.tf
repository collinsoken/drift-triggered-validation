# cell2.tf — Cell 2 baseline: Privilege Escalation x IAM trust-policy drift.
# (Was "baseline.tf" in the demo — renamed for consistency; the shared data source moved to main.tf.)
#
#   target     — a privileged role worth stealing; its trust policy decides who may assume it.
#   intended   — the legitimate caller (baseline trust is scoped to it, behind an ExternalId guard).
#   entry_role — the assumed-compromised FOOTHOLD the attacker operates from.
# `intended_can_assume` lets the propagation gate use "intended + ExternalId can assume target" as a
# side-effect-free positive control.

resource "aws_iam_role" "intended" {
  name = "${var.name_prefix}-intended"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "intended_can_assume" {
  name = "allow-assume-target"
  role = aws_iam_role.intended.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = aws_iam_role.target.arn }]
  })
}

resource "aws_iam_role" "entry_role" {
  name = "${var.name_prefix}-entry_role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "entry_role_can_try_assume" {
  name = "allow-assume-target"
  role = aws_iam_role.entry_role.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = aws_iam_role.target.arn }]
  })
}

# BASELINE trust embodies the secure pattern: trusts `intended` ONLY, behind an ExternalId condition.
resource "aws_iam_role" "target" {
  name = "${var.name_prefix}-target"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "BaselineTrustIntendedWithExternalId"
      Effect    = "Allow"
      Principal = { AWS = aws_iam_role.intended.arn }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "sts:ExternalId" = var.external_id_secret } }
    }]
  })
}

resource "aws_iam_role_policy" "target_sensitive" {
  name = "sensitive-scoped-permission"
  role = aws_iam_role.target.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::${var.name_prefix}-sensitive-*/*" }]
  })
}
