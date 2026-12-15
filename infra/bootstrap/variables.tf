variable "aws_region" {
  description = "AWS region for Terraform state bucket"
  type        = string
  default     = "us-east-1"
}

variable "github_repo" {
  description = "GitHub repository in owner/repo format (e.g., gowdasudarshan/incident-analyzer)"
  type        = string
}

variable "create_oidc_provider" {
  description = "Set false if GitHub OIDC provider already exists in this AWS account"
  type        = bool
  default     = false
}
