variable "project" {
  description = "Short lowercase project identifier applied to all resources."
  type        = string
  default     = "aegis"
}

variable "environment" {
  description = "Deployment environment name (dev, demo, or prod)."
  type        = string

  validation {
    condition     = contains(["dev", "demo", "prod"], var.environment)
    error_message = "environment must be one of: dev, demo, prod."
  }
}

variable "owner" {
  description = "Team or owner contact tag."
  type        = string
  default     = "platform-security"
}

variable "cost_center" {
  description = "FinOps cost-allocation tag."
  type        = string
  default     = "aegis-core"
}

variable "data_class" {
  description = "Default data sensitivity classification tag."
  type        = string
  default     = "confidential-tenant"
}
