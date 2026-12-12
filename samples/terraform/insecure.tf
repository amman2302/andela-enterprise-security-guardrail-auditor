# =============================================================================
# SAMPLE: INSECURE TERRAFORM - INTENTIONALLY MISCONFIGURED. DO NOT DEPLOY.
# Purpose : deterministic demo/test input for the IaC Security Auditor.
# Covers  : S3, security group, RDS, EBS, IAM, CloudTrail (one weakness set each).
# Note    : the password below is a fake placeholder; the auditor redacts it.
# =============================================================================

variable "environment" {
  type    = string
  default = "demo"
}

# [S3] public-read ACL, no encryption, no versioning, no public access block, no logging
resource "aws_s3_bucket" "insecure_bucket" {
  bucket = "auditor-sample-insecure-bucket"
  acl    = "public-read"

  tags = {
    Sample      = "insecure"
    Environment = var.environment
  }
}

# [SG] SSH, RDP and all ports open to the internet (IPv4 and IPv6), unrestricted egress
resource "aws_security_group" "insecure_sg" {
  name        = "sample-insecure-sg"
  description = "INSECURE sample: admin ports open to the internet"

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description      = "RDP from anywhere"
    from_port        = 3389
    to_port          = 3389
    protocol         = "tcp"
    ipv6_cidr_blocks = ["::/0"]
  }

  ingress {
    description = "Every port from anywhere"
    from_port   = 0
    to_port     = 65535
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# [RDS] publicly accessible, unencrypted, hard-coded password, no backups
resource "aws_db_instance" "insecure_db" {
  identifier              = "sample-insecure-db"
  engine                  = "mysql"
  instance_class          = "db.t3.micro"
  allocated_storage       = 20
  username                = "admin"
  password                = "FakePassword123!"
  publicly_accessible     = true
  storage_encrypted       = false
  backup_retention_period = 0
  deletion_protection     = false
  skip_final_snapshot     = true
}

# [EBS] unencrypted volume
resource "aws_ebs_volume" "insecure_volume" {
  availability_zone = "us-east-1a"
  size              = 10
  encrypted         = false
}

# [IAM] wildcard admin policy (Action "*" on Resource "*")
resource "aws_iam_policy" "insecure_policy" {
  name   = "sample-insecure-admin"
  policy = <<-POLICY
    {
      "Version": "2012-10-17",
      "Statement": [
        {"Effect": "Allow", "Action": "*", "Resource": "*"}
      ]
    }
  POLICY
}

# [CloudTrail] logging switched off, single region, no log file validation, no KMS
resource "aws_cloudtrail" "insecure_trail" {
  name                          = "sample-insecure-trail"
  s3_bucket_name                = aws_s3_bucket.insecure_bucket.id
  is_multi_region_trail         = false
  include_global_service_events = false
  enable_log_file_validation    = false
  enable_logging                = false
}
