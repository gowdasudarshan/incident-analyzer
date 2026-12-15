output "analyzer_function_name" {
  value = aws_lambda_function.analyzer.function_name
}

output "victim_function_name" {
  value = aws_lambda_function.victim.function_name
}

output "sns_topic_arn" {
  value = aws_sns_topic.alarms.arn
}

output "dynamodb_table_name" {
  value = aws_dynamodb_table.incidents.name
}

output "slack_webhook_ssm_param" {
  value = aws_ssm_parameter.slack_webhook.name
}

output "rca_reports_topic_arn" {
  value = aws_sns_topic.rca_reports.arn
}
