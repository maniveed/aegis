output "vpc_id" {
  description = "Identifier of the AEGIS VPC."
  value       = aws_vpc.this.id
}

output "vpc_cidr" {
  description = "Primary IPv4 CIDR block of the AEGIS VPC."
  value       = aws_vpc.this.cidr_block
}

output "public_subnet_ids" {
  description = "Two public subnet IDs hosting only the ALB across two AZs."
  value       = aws_subnet.public[*].id
}

output "app_subnet_ids" {
  description = "Two private application subnet IDs hosting ECS Fargate tasks and VPC endpoints."
  value       = aws_subnet.app[*].id
}

output "data_subnet_ids" {
  description = "Two isolated data subnet IDs hosting RDS PostgreSQL and ElastiCache Redis."
  value       = aws_subnet.data[*].id
}

output "vpc_endpoint_ids" {
  description = "Created VPC endpoint IDs eliminating NAT Gateway dependency."
  value       = merge({ s3 = aws_vpc_endpoint.s3.id }, { for k, v in aws_vpc_endpoint.interface : k => v.id })
}
