variable "aws_region" {
  description = "AWS region (us-east-1 recommended for widest Bedrock model availability)"
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Prefix for all AWS resources"
  type        = string
  default     = "incident-analyzer"
}

variable "bedrock_model_id" {
  description = "Amazon Bedrock model ID (swap via variable without changing Python code)"
  type        = string
  default     = "amazon.nova-micro-v1:0"
}

variable "reserved_concurrency" {
  description = "Lambda reserved concurrency cap (-1 disables reservation on low-quota accounts)"
  type        = number
  default     = -1
}

variable "rca_alert_email" {
  description = "Email address to receive detailed RCA and remediation reports via SNS"
  type        = string
  default     = ""
}
