variable "name_prefix" {
  description = "Resource naming prefix (for example, aegis-demo)."
  type        = string
}

variable "aws_region" {
  description = "AWS region hosting CloudWatch alarms and dashboard."
  type        = string
  default     = "ap-south-1"
}

variable "kms_key_arn" {
  description = "Customer-managed KMS key ARN encrypting SNS alert topics."
  type        = string
}

variable "ecs_cluster_name" {
  description = "ECS cluster name monitored for high CPU utilization."
  type        = string
}

variable "ecs_api_service_name" {
  description = "ECS API service name monitored by CloudWatch alarms."
  type        = string
}

variable "alb_arn_suffix" {
  description = "ALB ARN suffix used for 5xx error metric alarms."
  type        = string
}

variable "postgres_instance_id" {
  description = "RDS PostgreSQL instance ID monitored for CPU and storage alarms."
  type        = string
}

variable "monthly_budget_usd" {
  description = "Monthly AWS spend budget threshold (USD) enforcing cost alerts day one."
  type        = number
  default     = 150
}

variable "alert_email" {
  description = "Optional email endpoint subscribed to SNS budget and operational alarms."
  type        = string
  default     = ""
}

variable "tags" {
  description = "Common governance tags applied to observability resources."
  type        = map(string)
  default     = {}
}
