aws_region          = "ap-south-1"
environment         = "dev"
owner               = "platform-security"
vpc_cidr            = "10.40.0.0/16"
acm_certificate_arn = "arn:aws:acm:ap-south-1:123456789012:certificate/00000000-0000-0000-0000-000000000000"
api_image           = "ghcr.io/maniveed/aegis/aegis-api:v0.11.0"
monthly_budget_usd  = 150
