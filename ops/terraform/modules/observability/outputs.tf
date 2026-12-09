output "alerts_sns_topic_arn" {
  description = "SNS topic ARN receiving CloudWatch and AWS Budgets notifications."
  value       = aws_sns_topic.alerts.arn
}

output "budget_name" {
  description = "Name of the day-one AWS monthly cost budget."
  value       = aws_budgets_budget.monthly.name
}

output "cloudwatch_dashboard_name" {
  description = "CloudWatch dashboard name summarizing ALB, ECS, and RDS metrics."
  value       = aws_cloudwatch_dashboard.overview.dashboard_name
}
