variable "name_prefix" {
  description = "Resource naming prefix (for example, aegis-demo)."
  type        = string
}

variable "aws_region" {
  description = "AWS region hosting ECS Fargate, ALB, and WAFv2."
  type        = string
  default     = "ap-south-1"
}

variable "vpc_id" {
  description = "VPC identifier containing public ALB and private ECS subnets."
  type        = string
}

variable "vpc_cidr" {
  description = "VPC IPv4 CIDR block restricting private task egress."
  type        = string
}

variable "public_subnet_ids" {
  description = "Two public subnet IDs for the Application Load Balancer."
  type        = list(string)
}

variable "app_subnet_ids" {
  description = "Two private application subnet IDs for ECS Fargate tasks."
  type        = list(string)
}

variable "ecs_execution_role_arn" {
  description = "IAM role ARN used by ECS to pull images and fetch Secrets Manager secrets."
  type        = string
}

variable "ecs_task_role_arn" {
  description = "Non-privileged IAM role ARN assumed by the API and worker containers."
  type        = string
}

variable "kms_key_arn" {
  description = "Customer-managed KMS key ARN encrypting ECS and WAF CloudWatch log groups."
  type        = string
}

variable "access_logs_bucket_id" {
  description = "S3 bucket ID receiving ALB access logs."
  type        = string
}

variable "audit_worm_bucket_id" {
  description = "Immutable S3 WORM bucket name configured on the API container."
  type        = string
}

variable "acm_certificate_arn" {
  description = "ACM TLS certificate ARN attached to the HTTPS 443 ALB listener."
  type        = string
}

variable "cognito_jwks_url" {
  description = "Cognito OIDC JWKS URL verified by the API JWT validator."
  type        = string
}

variable "cognito_issuer_url" {
  description = "Cognito OIDC issuer URL expected in verified access tokens."
  type        = string
}

variable "postgres_endpoint" {
  description = "Private RDS PostgreSQL endpoint address."
  type        = string
}

variable "redis_primary_endpoint" {
  description = "Private ElastiCache Redis TLS endpoint address."
  type        = string
}

variable "redis_auth_secret_arn" {
  description = "Secrets Manager ARN providing the ElastiCache Redis auth token."
  type        = string
}

variable "api_image" {
  description = "Immutable digest-pinned GHCR or ECR container image reference."
  type        = string
}

variable "api_cpu" {
  description = "Fargate vCPU units allocated to each API task."
  type        = string
  default     = "512"
}

variable "api_memory" {
  description = "Fargate memory (MiB) allocated to each API task."
  type        = string
  default     = "1024"
}

variable "api_desired_count" {
  description = "Desired baseline number of ECS API tasks."
  type        = number
  default     = 1
}

variable "api_max_count" {
  description = "Maximum ECS API tasks allowed under CPU autoscaling."
  type        = number
  default     = 4
}

variable "worker_cpu" {
  description = "Fargate vCPU units allocated to the ingestion/background worker task."
  type        = string
  default     = "256"
}

variable "worker_memory" {
  description = "Fargate memory (MiB) allocated to the ingestion/background worker task."
  type        = string
  default     = "512"
}

variable "alb_allowed_cidrs" {
  description = "IPv4 CIDRs allowed to send HTTPS 443 traffic to the public WAF-protected ALB."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "deletion_protection" {
  description = "Enable ALB deletion protection."
  type        = bool
  default     = false
}

variable "environment_name" {
  description = "Runtime AEGIS_ENV value injected into containers."
  type        = string
  default     = "demo"
}

variable "tags" {
  description = "Common governance tags applied to compute resources."
  type        = map(string)
  default     = {}
}
