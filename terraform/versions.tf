terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }
  # Local state on purpose (see README). *.tfstate is git-ignored.
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { Project = "nightwatch-ai", ManagedBy = "terraform" }
  }
}
