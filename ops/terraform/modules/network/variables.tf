variable "name_prefix" {
  description = "Resource naming prefix (for example, aegis-demo)."
  type        = string
}

variable "aws_region" {
  description = "AWS region hosting the VPC and interface endpoints."
  type        = string
  default     = "ap-south-1"
}

variable "vpc_cidr" {
  description = "IPv4 CIDR block allocated to the AEGIS VPC."
  type        = string
  default     = "10.42.0.0/16"
}

variable "availability_zones" {
  description = "Two AWS Availability Zones used for redundant subnets."
  type        = list(string)
  default     = ["ap-south-1a", "ap-south-1b"]

  validation {
    condition     = length(var.availability_zones) == 2
    error_message = "Exactly two Availability Zones must be supplied."
  }
}

variable "public_subnet_cidrs" {
  description = "CIDR blocks for ALB public subnets across two AZs."
  type        = list(string)
  default     = ["10.42.0.0/24", "10.42.1.0/24"]

  validation {
    condition     = length(var.public_subnet_cidrs) == 2
    error_message = "Exactly two public subnet CIDRs must be supplied."
  }
}

variable "app_subnet_cidrs" {
  description = "CIDR blocks for private ECS application subnets across two AZs."
  type        = list(string)
  default     = ["10.42.16.0/20", "10.42.32.0/20"]

  validation {
    condition     = length(var.app_subnet_cidrs) == 2
    error_message = "Exactly two app subnet CIDRs must be supplied."
  }
}

variable "data_subnet_cidrs" {
  description = "CIDR blocks for isolated RDS and ElastiCache subnets across two AZs."
  type        = list(string)
  default     = ["10.42.64.0/24", "10.42.65.0/24"]

  validation {
    condition     = length(var.data_subnet_cidrs) == 2
    error_message = "Exactly two data subnet CIDRs must be supplied."
  }
}

variable "tags" {
  description = "Common governance tags applied to all network resources."
  type        = map(string)
  default     = {}
}
