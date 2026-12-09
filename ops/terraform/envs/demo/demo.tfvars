aws_region                  = "ap-south-1"
environment                 = "demo"
owner                       = "platform-security"
vpc_cidr                    = "10.42.0.0/16"
acm_certificate_arn         = "arn:aws:acm:ap-south-1:123456789012:certificate/00000000-0000-0000-0000-000000000000"
api_image                   = "ghcr.io/maniveed/aegis/aegis-api:v0.11.0"
create_github_oidc_provider = true
monthly_budget_usd          = 250
