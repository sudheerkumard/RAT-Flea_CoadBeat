terraform {
  required_version = ">= 1.5.0"
}

# Synthetic infrastructure snapshot for authorised demo validation.
resource "aws_s3_bucket" "customer_data" {
  bucket = "rf-customer-data-prod"
  acl    = "public-read"
}

resource "aws_security_group_rule" "edge_ssh" {
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = "sg-0edgegateway"
}

resource "aws_iam_policy" "ci_deployer" {
  name = "ci-deployer-policy"
  policy = <<POLICY
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}
POLICY
}
