# main.tf — shared plumbing used by every cell.
#
# Terraform merges all *.tf in this folder into one configuration, so there is no load order; this
# file just holds the pieces that aren't specific to any single cell. The provider + its default
# tags live in versions.tf; the account-id lookup below is referenced by every cell*.tf.

data "aws_caller_identity" "current" {}
