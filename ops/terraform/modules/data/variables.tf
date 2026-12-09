variable "name_prefix" {
  description = "Resource naming prefix (for example, aegis-demo)."
  type        = string
}

variable "aws_region" {
  description = "AWS region hosting RDS, ElastiCache, KMS, Secrets Manager, and S3."
  type        = string
  default     = "ap-south-1"
}

variable "vpc_id" {
  description = "VPC identifier containing isolated data subnets."
  type        = string
}

variable "data_subnet_ids" {
  description = "Isolated subnet IDs used for RDS and ElastiCache subnet groups."
  type        = list(string)
}

variable "app_subnet_cidrs" {
  description = "Private application subnet CIDRs allowed to reach Postgres and Redis."
  type        = list(string)
}

variable "rds_monitoring_role_arn" {
  description = "IAM role ARN granted permission for RDS Enhanced Monitoring."
  type        = string
}

variable "rds_instance_class" {
  description = "RDS PostgreSQL instance class."
  type        = string
  default     = "db.t4g.micro"
}

variable "rds_allocated_storage_gb" {
  description = "Initial RDS storage allocation in GiB."
  type        = number
  default     = 20
}

variable "rds_multi_az" {
  description = "Enable Multi-AZ standby replication for RDS PostgreSQL."
  type        = bool
  default     = false
}

variable "redis_node_type" {
  description = "ElastiCache Redis cache node type."
  type        = string
  default     = "cache.t4g.micro"
}

variable "redis_multi_az" {
  description = "Enable Multi-AZ and automatic failover for ElastiCache Redis."
  type        = bool
  default     = false
}

variable "backup_retention_days" {
  description = "Automated PITR backup retention period in days."
  type        = number
  default     = 7
}

variable "audit_retention_days" {
  description = "Default Object Lock retention period for immutable WORM audit batches."
  type        = number
  default     = 365
}

variable "audit_object_lock_mode" {
  description = "S3 Object Lock mode (GOVERNANCE or COMPLIANCE)."
  type        = string
  default     = "GOVERNANCE"

  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.audit_object_lock_mode)
    error_message = "audit_object_lock_mode must be GOVERNANCE or COMPLIANCE."
  }
}

variable "deletion_protection" {
  description = "Protect stateful databases and snapshots from accidental deletion."
  type        = bool
  default     = false
}

variable "tags" {
  description = "Common governance tags applied to stateful data resources."
  type        = map(string)
  default     = {}
}
