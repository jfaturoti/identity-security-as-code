# LAB: least-privilege AWS IAM with a permission boundary and tag-based access (ABAC).
# Not applied to any real account. Validate with: terraform init && terraform validate

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

provider "aws" {
  region = var.region
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "bucket" {
  description = "The one bucket this workload may use."
  type        = string
  default     = "example-claims-analytics-data"
}

variable "project" {
  description = "Project tag that the role and the resources it may touch must share."
  type        = string
  default     = "claims-analytics"
}

# The boundary caps what any role created under it can ever do, whatever its own policy says.
data "aws_iam_policy_document" "boundary" {
  statement {
    sid       = "AllowDataAccessOnly"
    actions   = ["s3:GetObject", "s3:PutObject", "s3:PutObjectTagging", "s3:ListBucket"]
    resources = ["arn:aws:s3:::${var.bucket}", "arn:aws:s3:::${var.bucket}/*"]
  }
  statement {
    sid       = "DenyIdentityChanges"
    effect    = "Deny"
    actions   = ["iam:*", "organizations:*", "sts:AssumeRole"]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "boundary" {
  name   = "${var.project}-boundary"
  policy = data.aws_iam_policy_document.boundary.json
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "workload" {
  name                 = "${var.project}-workload"
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  permissions_boundary = aws_iam_policy.boundary.arn
  tags = {
    project = var.project
  }
}

# ABAC: the role may read objects whose project tag matches its own, and may write only
# objects it tags with that same project. Reads check the tag already on the object
# (s3:ExistingObjectTag); writes check the tag in the request (s3:RequestObjectTag), because a
# new object has no existing tag yet. Both are limited to one named bucket.
data "aws_iam_policy_document" "abac" {
  statement {
    sid       = "ReadMatchingProject"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::${var.bucket}/*"]
    condition {
      test     = "StringEquals"
      variable = "s3:ExistingObjectTag/project"
      values   = ["$${aws:PrincipalTag/project}"]
    }
  }
  statement {
    sid       = "WriteOnlyTaggedWithOwnProject"
    actions   = ["s3:PutObject", "s3:PutObjectTagging"]
    resources = ["arn:aws:s3:::${var.bucket}/*"]
    condition {
      test     = "StringEquals"
      variable = "s3:RequestObjectTag/project"
      values   = ["$${aws:PrincipalTag/project}"]
    }
  }
  statement {
    sid       = "ListOwnBucket"
    actions   = ["s3:ListBucket"]
    resources = ["arn:aws:s3:::${var.bucket}"]
  }
}

resource "aws_iam_role_policy" "abac" {
  name   = "${var.project}-abac"
  role   = aws_iam_role.workload.id
  policy = data.aws_iam_policy_document.abac.json
}
