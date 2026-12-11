terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0, < 7.0"
    }
  }
}

variable "aws_region" {
  type        = string
  description = "AWS region for the private applicant document bucket."
}

variable "bucket_name" {
  type        = string
  description = "Globally unique S3 bucket name."
}

provider "aws" {
  region = var.aws_region
}

resource "aws_s3_bucket" "applicant_documents" {
  bucket = var.bucket_name
}

resource "aws_s3_bucket_public_access_block" "applicant_documents" {
  bucket                  = aws_s3_bucket.applicant_documents.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "applicant_documents" {
  bucket = aws_s3_bucket.applicant_documents.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "applicant_documents" {
  bucket = aws_s3_bucket.applicant_documents.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "applicant_documents" {
  bucket = aws_s3_bucket.applicant_documents.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

data "aws_iam_policy_document" "require_tls" {
  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = [
      aws_s3_bucket.applicant_documents.arn,
      "${aws_s3_bucket.applicant_documents.arn}/*"
    ]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "require_tls" {
  bucket = aws_s3_bucket.applicant_documents.id
  policy = data.aws_iam_policy_document.require_tls.json
}

output "bucket_name" {
  value = aws_s3_bucket.applicant_documents.bucket
}
