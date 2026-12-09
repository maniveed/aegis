output "data_kms_key_arn" {
  description = "Customer-managed KMS key ARN encrypting stateful AEGIS resources."
  value       = aws_kms_key.data.arn
}

output "access_logs_bucket_id" {
  description = "S3 bucket ID receiving S3 server access logs and ALB access logs."
  value       = aws_s3_bucket.access_logs.id
}

output "audit_worm_bucket_id" {
  description = "Immutable S3 Object Lock WORM bucket storing Merkle-signed audit batches."
  value       = aws_s3_bucket.audit_worm.id
}

output "audit_worm_bucket_arn" {
  description = "ARN of the immutable WORM audit S3 bucket."
  value       = aws_s3_bucket.audit_worm.arn
}

output "postgres_endpoint" {
  description = "Private RDS PostgreSQL endpoint address."
  value       = aws_db_instance.postgres.address
}

output "postgres_instance_id" {
  description = "RDS PostgreSQL instance identifier."
  value       = aws_db_instance.postgres.id
}

output "postgres_master_secret_arn" {
  description = "Secrets Manager ARN of the AWS-managed RDS master credential."
  value       = aws_db_instance.postgres.master_user_secret[0].secret_arn
}

output "redis_primary_endpoint" {
  description = "Private ElastiCache Redis TLS endpoint address."
  value       = aws_elasticache_replication_group.redis.primary_endpoint_address
}

output "redis_auth_secret_arn" {
  description = "Secrets Manager ARN storing the ElastiCache Redis auth token."
  value       = aws_secretsmanager_secret.redis_auth.arn
}
