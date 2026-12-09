variable "name_prefix" {
  description = "Resource naming prefix (for example, aegis-demo)."
  type        = string
}

variable "aws_region" {
  description = "AWS region hosting Cognito and IAM roles."
  type        = string
  default     = "ap-south-1"
}

variable "deletion_protection" {
  description = "Enable deletion protection on the Cognito user pool."
  type        = bool
  default     = false
}

variable "cognito_callback_urls" {
  description = "Allowed OAuth2 callback URLs for the Cognito app client."
  type        = list(string)
  default     = ["http://localhost:8000/docs/oauth2-redirect"]
}

variable "cognito_logout_urls" {
  description = "Allowed logout redirect URLs for the Cognito app client."
  type        = list(string)
  default     = ["http://localhost:8000/"]
}

variable "github_repository" {
  description = "GitHub repository owner/name permitted to assume the OIDC deploy role."
  type        = string
  default     = "maniveed/aegis"
}

variable "create_github_oidc_provider" {
  description = "Create an IAM OIDC identity provider for GitHub Actions."
  type        = bool
  default     = false
}

variable "tags" {
  description = "Common governance tags applied to identity resources."
  type        = map(string)
  default     = {}
}
