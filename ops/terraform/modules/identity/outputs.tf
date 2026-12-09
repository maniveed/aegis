output "cognito_user_pool_id" {
  description = "Cognito User Pool ID for AEGIS OIDC authentication."
  value       = aws_cognito_user_pool.this.id
}

output "cognito_issuer_url" {
  description = "OIDC issuer URL exposed by the Cognito User Pool."
  value       = "https://cognito-idp.${var.aws_region}.amazonaws.com/${aws_cognito_user_pool.this.id}"
}

output "cognito_jwks_url" {
  description = "JWKS URL consumed by AEGIS JWT verification."
  value       = "https://cognito-idp.${var.aws_region}.amazonaws.com/${aws_cognito_user_pool.this.id}/.well-known/jwks.json"
}

output "cognito_client_id" {
  description = "Cognito OAuth2/OIDC client identifier."
  value       = aws_cognito_user_pool_client.api.id
}

output "ecs_execution_role_arn" {
  description = "ARN of the ECS execution IAM role."
  value       = aws_iam_role.ecs_execution.arn
}

output "ecs_task_role_arn" {
  description = "ARN of the non-privileged ECS runtime task IAM role."
  value       = aws_iam_role.ecs_task.arn
}

output "rds_monitoring_role_arn" {
  description = "ARN of the IAM role used by RDS Enhanced Monitoring."
  value       = aws_iam_role.rds_monitoring.arn
}

output "github_deploy_role_arn" {
  description = "ARN of the GitHub OIDC deployment role when created, otherwise empty."
  value       = var.create_github_oidc_provider ? aws_iam_role.github_deploy[0].arn : ""
}
