output "tf_state_bucket" {
  description = "Add as GitHub Repository Variable TF_STATE_BUCKET"
  value       = aws_s3_bucket.tf_state.bucket
}

output "github_actions_role_arn" {
  description = "Add as GitHub Repository Secret AWS_ROLE_ARN"
  value       = aws_iam_role.github_actions.arn
}
