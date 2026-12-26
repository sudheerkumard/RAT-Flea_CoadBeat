# RAT Flea CoadBeat — AWS reference outline. Not applied or validated in this build.
# See README.md before use.

terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 5.0" }
    random  = { source = "hashicorp/random", version = "~> 3.6" }
  }
}

provider "aws" {
  region = var.aws_region
}

variable "aws_region" {
  type    = string
  default = "eu-west-1"
}

variable "project" {
  type    = string
  default = "coadbeat"
}

variable "environment" {
  type    = string
  default = "production"
}

variable "vpc_cidr" {
  type    = string
  default = "10.42.0.0/16"
}

data "aws_availability_zones" "available" {
  state = "available"
}

resource "random_password" "db" {
  length  = 32
  special = false
}

resource "random_password" "jwt" {
  length  = 64
  special = false
}

resource "aws_kms_key" "coadbeat" {
  description         = "CoadBeat ${var.environment} encryption key"
  enable_key_rotation = true
  deletion_window_in_days = 30
}

resource "aws_vpc" "coadbeat" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "${var.project}-${var.environment}" }
}

resource "aws_subnet" "private" {
  count             = 2
  vpc_id            = aws_vpc.coadbeat.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, count.index + 10)
  availability_zone = data.aws_availability_zones.available.names[count.index]
  tags              = { Name = "${var.project}-private-${count.index}" }
}

resource "aws_subnet" "public" {
  count                   = 2
  vpc_id                  = aws_vpc.coadbeat.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, count.index + 20)
  availability_zone       = data.aws_availability_zones.available.names[count.index]
  map_public_ip_on_launch = false
  tags                    = { Name = "${var.project}-public-${count.index}" }
}

resource "aws_security_group" "rds" {
  name        = "${var.project}-${var.environment}-rds"
  description = "Allow PostgreSQL only from the cluster security group"
  vpc_id      = aws_vpc.coadbeat.id
}

resource "aws_db_subnet_group" "coadbeat" {
  name       = "${var.project}-${var.environment}"
  subnet_ids = aws_subnet.private[*].id
}

resource "aws_db_instance" "coadbeat" {
  identifier                  = "${var.project}-${var.environment}"
  engine                      = "postgres"
  engine_version              = "16"
  instance_class              = "db.r6g.large"
  allocated_storage           = 100
  max_allocated_storage       = 500
  db_name                     = "coadbeat"
  username                    = "coadbeat"
  password                    = random_password.db.result
  db_subnet_group_name        = aws_db_subnet_group.coadbeat.name
  vpc_security_groups         = [aws_security_group.rds.id]
  storage_encrypted           = true
  kms_key_id                  = aws_kms_key.coadbeat.arn
  backup_retention_period     = 30
  deletion_protection         = true
  skip_final_snapshot         = false
  final_snapshot_identifier   = "${var.project}-${var.environment}-final"
  auto_minor_version_upgrade  = true
  publicly_accessible         = false
}

resource "aws_s3_bucket" "data" {
  bucket_prefix = "${var.project}-${var.environment}-data-"
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "data" {
  bucket = aws_s3_bucket.data.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.coadbeat.arn
    }
  }
}

resource "aws_secretsmanager_secret" "app" {
  name_prefix             = "${var.project}-${var.environment}-"
  kms_key_id              = aws_kms_key.coadbeat.arn
  recovery_window_in_days = 30
}

resource "aws_secretsmanager_secret_version" "app" {
  secret_id = aws_secretsmanager_secret.app.id
  secret_string = jsonencode({
    COADBEAT_JWT_SECRET = random_password.jwt.result
    COADBEAT_DATABASE_URL = "postgresql+psycopg://coadbeat:${random_password.db.result}@${aws_db_instance.coadbeat.address}:5432/coadbeat"
  })
}

# EKS cluster and managed node group follow the same pattern; add the official
# terraform-aws-modules/eks/aws module with private subnets and IRSA enabled.
output "database_endpoint" {
  value = aws_db_instance.coadbeat.address
}

output "report_bucket" {
  value = aws_s3_bucket.data.bucket
}

output "app_secret_arn" {
  value = aws_secretsmanager_secret.app.arn
}
