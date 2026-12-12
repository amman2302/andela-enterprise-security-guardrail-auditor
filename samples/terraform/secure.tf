# =============================================================================
# SAMPLE: SECURE TERRAFORM - HARDENED REFERENCE. Mirrors insecure.tf.
# Purpose : deterministic demo/test input for the IaC Security Auditor.
# Covers  : S3, security group, RDS, EBS, IAM, CloudTrail (+ KMS key they share).
# =============================================================================

variable "db_password" {
  type      = string
  sensitive = true
}

# [KMS] customer-managed key with rotation, used by S3, RDS, EBS and CloudTrail
resource "aws_kms_key" "secure_key" {
  description         = "SECURE sample key"
  enable_key_rotation = true
}

# [S3] private bucket, KMS encryption, versioning, public access blocked, access logging
resource "aws_s3_bucket" "secure_bucket" {
  bucket = "auditor-sample-secure-bucket"

  tags = {
    Sample = "secure"
  }
}

resource "aws_s3_bucket_public_access_block" "secure_bucket" {
  bucket                  = aws_s3_bucket.secure_bucket.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "secure_bucket" {
  bucket = aws_s3_bucket.secure_bucket.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.secure_key.arn
    }
  }
}

resource "aws_s3_bucket_versioning" "secure_bucket" {
  bucket = aws_s3_bucket.secure_bucket.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_logging" "secure_bucket" {
  bucket        = aws_s3_bucket.secure_bucket.id
  target_bucket = "auditor-sample-access-logs"
  target_prefix = "secure-bucket/"
}

# [SG] HTTPS from the corporate network only, egress limited to HTTPS
resource "aws_security_group" "secure_sg" {
  name        = "sample-secure-sg"
  description = "SECURE sample: HTTPS from internal network only"

  ingress {
    description = "HTTPS from internal network"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }

  egress {
    description = "HTTPS out"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}

# [RDS] private, encrypted with KMS, password from a sensitive variable, backups on
resource "aws_db_instance" "secure_db" {
  identifier              = "sample-secure-db"
  engine                  = "mysql"
  instance_class          = "db.t3.micro"
  allocated_storage       = 20
  username                = "app_admin"
  password                = var.db_password
  publicly_accessible     = false
  storage_encrypted       = true
  kms_key_id              = aws_kms_key.secure_key.arn
  backup_retention_period = 7
  deletion_protection     = true
  skip_final_snapshot     = false
}

# [EBS] encrypted with the customer-managed key
resource "aws_ebs_volume" "secure_volume" {
  availability_zone = "us-east-1a"
  size              = 10
  encrypted         = true
  kms_key_id        = aws_kms_key.secure_key.arn
}

# [IAM] least privilege: read objects from one bucket
resource "aws_iam_policy" "secure_policy" {
  name   = "sample-secure-read-only"
  policy = <<-POLICY
    {
      "Version": "2012-10-17",
      "Statement": [
        {
          "Effect": "Allow",
          "Action": ["s3:GetObject"],
          "Resource": "arn:aws:s3:::auditor-sample-secure-bucket/*"
        }
      ]
    }
  POLICY
}

# [CloudTrail] multi-region, global events, log validation, KMS encrypted
resource "aws_cloudtrail" "secure_trail" {
  name                          = "sample-secure-trail"
  s3_bucket_name                = aws_s3_bucket.secure_bucket.id
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  kms_key_id                    = aws_kms_key.secure_key.arn
}
