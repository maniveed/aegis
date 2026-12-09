variable "aws_region" {
  description = "Target AWS region for the demo environment."
  type        = string
  default     = "ap-south-1"
}

variable "environment" {
  description = "Environment name."
  type        = string
  default     = "demo"
}

variable "owner" {
  description = "Owner cost-allocation tag."
  type        = string
  default     = "platform-security"
}

variable "vpc_cidr" {
  description = "VPC CIDR block for demo."
  type        = string
  default     = "10.42.0.0/16"
}

variable "availability_zones" {
  description = "Two Availability Zones for subnet placement."
  type        = list(string)
  default     = ["ap-south-1a", "ap-south-1b"]
}

variable "public_subnet_cidrs" {
  description = "Public ALB subnet CIDRs."
  type        = list(string)
  default     = ["10.42.0.0/24", "10.42.1.0/24"]
}

variable "app_subnet_cidrs" {
  description = "Private ECS application subnet CIDRs."
  type        = list(string)
  default     = ["10.42.16.0/20", "10.42.32.0/20"]
}

variable "data_subnet_cidrs" {
  description = "Isolated DB subnet CIDRs."
  type        = list(string)
  default     = ["10.42.64.0/24", "10.42.65.0/24"]
}

variable "acm_certificate_arn" {
  description = "ACM certificate ARN for HTTPS listener on the demo ALB."
  type        = string
}

variable "api_image" {
  description = "Container image reference run by ECS tasks (overridden by release.yml digest deploys)."
  type        = string
  default     = "ghcr.io/maniveed/aegis/aegis-api:v0.11.0"
}

variable "create_github_oidc_provider" {
  description = "Whether to provision the GitHub Actions OIDC IAM identity provider and deploy role."
  type        = bool
  default     = false
}

variable "monthly_budget_usd" {
  description = "Monthly AWS Budgets alert limit in USD."
  type        = number
  default     = 250
}

variable "alert_email" {
  description = "Optional SNS email subscriber for budget and CloudWatch alarms."
  type        = string
  default     = ""
}
