output "ecs_cluster_name" {
  description = "ECS cluster name running AEGIS API and worker tasks."
  value       = aws_ecs_cluster.this.name
}

output "ecs_api_service_name" {
  description = "ECS service name for the API deployment."
  value       = aws_ecs_service.api.name
}

output "alb_dns_name" {
  description = "Public DNS name of the WAF-protected Application Load Balancer."
  value       = aws_lb.this.dns_name
}

output "alb_arn_suffix" {
  description = "ALB ARN suffix used for CloudWatch metric dimensions."
  value       = aws_lb.this.arn_suffix
}

output "waf_web_acl_arn" {
  description = "ARN of the regional AWS WAFv2 WebACL attached to the ALB."
  value       = aws_wafv2_web_acl.this.arn
}
