terraform {
  required_version = ">= 1.6"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }

  # No backend here on purpose. For real use add an S3 backend with
  # versioning, SSE-KMS, and access limited to the deployer. This module
  # never writes secret values into state (see secrets.tf).
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      project    = "fleetgate"
      managed-by = "terraform"
    }
  }
}
