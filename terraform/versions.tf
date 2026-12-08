# versions.tf — pins Terraform and the AWS provider so the sandbox baseline is reproducible.
# (Reproducibility matters for the thesis: an examiner should be able to re-create the exact
#  sandbox state from these files.)

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.region
  # Credentials come from your AWS CLI profile / environment — NOT hardcoded here.
  # Run this against an ISOLATED sandbox account only (see README, Safety).
  default_tags {
    tags = {
      Project = "msc-drift-sandbox"
      Purpose = "thesis-sandbox"
    }
  }
}
