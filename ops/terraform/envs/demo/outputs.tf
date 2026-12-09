output "alb_dns_name" {
  description = "HTTPS Application Load Balancer DNS name for the demo environment."
  value       = module.compute.alb_dns_name
}

output "ecs_cluster_name" {
  description = "ECS cluster name."
  value       = module.compute.ecs_cluster_name
}

output "cognito_user_pool_id" {
  description = "Cognito User Pool ID."
  value       = module.identity.cognito_user_pool_id
}

output "audit_worm_bucket_id" {
  description = "Immutable S3 Object Lock audit archive bucket name."
  value       = module.data.audit_worm_bucket_id
}

output "alerts_sns_topic_arn" {
  description = "SNS topic ARN for CloudWatch and AWS Budgets alerts."
  value       = module.observability.alerts_sns_topic_arn
}

output "github_deploy_role_arn" {
  description = "GitHub Actions OIDC deploy IAM role ARN when provisioned."
  value       = module.identity.github_deploy_role_arn
}
