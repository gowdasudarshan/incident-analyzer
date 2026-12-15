# --- Package Python src/ for Lambda ---
data "archive_file" "lambda_pkg" {
  type        = "zip"
  source_dir  = "${path.module}/../src"
  output_path = "${path.module}/../dist/incident-analyzer.zip"
  excludes    = ["__pycache__", "*.pyc"]
}

# --- DynamoDB (Incidents + 15-min Deduplication) ---
resource "aws_dynamodb_table" "incidents" {
  name         = "${var.project_name}-records"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"
  range_key    = "sk"

  attribute {
    name = "pk"
    type = "S"
  }

  attribute {
    name = "sk"
    type = "S"
  }

  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }

  server_side_encryption {
    enabled = true
  }

  tags = {
    Project = var.project_name
  }
}

# --- SSM Parameter Store for Slack Webhook (update value manually in AWS Console/CLI) ---
resource "aws_ssm_parameter" "slack_webhook" {
  name        = "/${var.project_name}/slack-webhook-url"
  description = "Slack incoming webhook URL (set to DISABLED to skip Slack)"
  type        = "SecureString"
  value       = "DISABLED"

  lifecycle {
    ignore_changes = [value]
  }
}

# --- Outbound RCA Email Notification Topic (separate from alarms topic to prevent loops) ---
resource "aws_sns_topic" "rca_reports" {
  name = "${var.project_name}-rca-reports"
}

resource "aws_sns_topic_subscription" "rca_email" {
  count     = var.rca_alert_email != "" ? 1 : 0
  topic_arn = aws_sns_topic.rca_reports.arn
  protocol  = "email"
  endpoint  = var.rca_alert_email
}

# --- SNS -> SQS (15s delay + DLQ) -> Analyzer Lambda ---
resource "aws_sns_topic" "alarms" {
  name = "${var.project_name}-alarms"
}

resource "aws_sqs_queue" "alarm_dlq" {
  name                      = "${var.project_name}-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

resource "aws_sqs_queue" "alarm_queue" {
  name                       = "${var.project_name}-queue"
  delay_seconds              = 15
  visibility_timeout_seconds = 120
  sqs_managed_sse_enabled    = true

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.alarm_dlq.arn
    maxReceiveCount     = 3
  })
}

data "aws_iam_policy_document" "sqs_allow_sns" {
  statement {
    effect    = "Allow"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.alarm_queue.arn]

    principals {
      type        = "Service"
      identifiers = ["sns.amazonaws.com"]
    }

    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_sns_topic.alarms.arn]
    }
  }
}

resource "aws_sqs_queue_policy" "allow_sns" {
  queue_url = aws_sqs_queue.alarm_queue.id
  policy    = data.aws_iam_policy_document.sqs_allow_sns.json
}

resource "aws_sns_topic_subscription" "alarms_to_sqs" {
  topic_arn = aws_sns_topic.alarms.arn
  protocol  = "sqs"
  endpoint  = aws_sqs_queue.alarm_queue.arn
}

# --- Analyzer Lambda & Least-Privilege IAM ---
resource "aws_cloudwatch_log_group" "analyzer" {
  name              = "/aws/lambda/${var.project_name}"
  retention_in_days = 7
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "analyzer" {
  name               = "${var.project_name}-lambda-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "analyzer_least_privilege" {
  statement {
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = ["${aws_cloudwatch_log_group.analyzer.arn}:*"]
  }

  statement {
    effect = "Allow"
    actions = [
      "logs:StartQuery",
      "logs:GetQueryResults",
      "cloudwatch:GetMetricData",
      "cloudtrail:LookupEvents",
    ]
    resources = ["*"]
  }

  statement {
    effect = "Allow"
    actions = [
      "bedrock:InvokeModel",
      "aws-marketplace:ViewSubscriptions",
    ]
    resources = ["*"]
  }

  statement {
    effect = "Allow"
    actions = [
      "dynamodb:GetItem",
      "dynamodb:PutItem",
    ]
    resources = [aws_dynamodb_table.incidents.arn]
  }

  statement {
    effect    = "Allow"
    actions   = ["ssm:GetParameter"]
    resources = [aws_ssm_parameter.slack_webhook.arn]
  }

  statement {
    effect = "Allow"
    actions = [
      "sqs:ReceiveMessage",
      "sqs:DeleteMessage",
      "sqs:GetQueueAttributes",
    ]
    resources = [aws_sqs_queue.alarm_queue.arn]
  }

  statement {
    effect    = "Allow"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.rca_reports.arn]
  }
}

resource "aws_iam_role_policy" "analyzer" {
  name   = "${var.project_name}-least-privilege"
  role   = aws_iam_role.analyzer.id
  policy = data.aws_iam_policy_document.analyzer_least_privilege.json
}

resource "aws_lambda_function" "analyzer" {
  function_name                  = var.project_name
  role                           = aws_iam_role.analyzer.arn
  handler                        = "handler.lambda_handler"
  runtime                        = "python3.12"
  filename                       = data.archive_file.lambda_pkg.output_path
  source_code_hash               = data.archive_file.lambda_pkg.output_base64sha256
  timeout                        = 60
  memory_size                    = 256
  reserved_concurrent_executions = var.reserved_concurrency

  environment {
    variables = {
      BEDROCK_MODEL_ID    = var.bedrock_model_id
      DYNAMODB_TABLE      = aws_dynamodb_table.incidents.name
      SLACK_WEBHOOK_PARAM = aws_ssm_parameter.slack_webhook.name
      RCA_EMAIL_TOPIC_ARN = aws_sns_topic.rca_reports.arn
      DEFAULT_LOG_GROUP   = aws_cloudwatch_log_group.victim.name
    }
  }

  depends_on = [aws_cloudwatch_log_group.analyzer]
}

resource "aws_lambda_event_source_mapping" "sqs_to_analyzer" {
  event_source_arn = aws_sqs_queue.alarm_queue.arn
  function_name    = aws_lambda_function.analyzer.arn
  batch_size       = 1
}

# --- Victim App Lambda + Critical Log Metric Filter + CloudWatch Alarms ---
resource "aws_cloudwatch_log_group" "victim" {
  name              = "/aws/lambda/${var.project_name}-victim"
  retention_in_days = 7
}

resource "aws_iam_role" "victim" {
  name               = "${var.project_name}-victim-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "victim_logs" {
  statement {
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = ["${aws_cloudwatch_log_group.victim.arn}:*"]
  }
}

resource "aws_iam_role_policy" "victim_logs" {
  name   = "${var.project_name}-victim-logs"
  role   = aws_iam_role.victim.id
  policy = data.aws_iam_policy_document.victim_logs.json
}

resource "aws_lambda_function" "victim" {
  function_name    = "${var.project_name}-victim"
  role             = aws_iam_role.victim.arn
  handler          = "victim.lambda_handler"
  runtime          = "python3.12"
  filename         = data.archive_file.lambda_pkg.output_path
  source_code_hash = data.archive_file.lambda_pkg.output_base64sha256
  timeout          = 15
  memory_size      = 128

  depends_on = [aws_cloudwatch_log_group.victim]
}

resource "aws_cloudwatch_log_metric_filter" "victim_critical" {
  name           = "${var.project_name}-victim-critical-logs"
  pattern        = "?CRITICAL ?ERROR ?FATAL"
  log_group_name = aws_cloudwatch_log_group.victim.name

  metric_transformation {
    name      = "VictimCriticalLogCount"
    namespace = "IncidentAnalyzer/Victim"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "victim_errors" {
  alarm_name          = "${var.project_name}-victim-errors"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 60
  statistic           = "Sum"
  threshold           = 1
  alarm_description   = "Triggers AI Incident Analyzer when the victim Lambda throws errors"
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.victim.function_name
  }

  alarm_actions = [aws_sns_topic.alarms.arn]
}

resource "aws_cloudwatch_metric_alarm" "victim_critical_logs" {
  alarm_name          = "${var.project_name}-victim-critical-logs"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = aws_cloudwatch_log_metric_filter.victim_critical.metric_transformation[0].name
  namespace           = aws_cloudwatch_log_metric_filter.victim_critical.metric_transformation[0].namespace
  period              = 60
  statistic           = "Sum"
  threshold           = 1
  alarm_description   = "Triggers AI Incident Analyzer when CRITICAL/ERROR/FATAL logs appear"
  treat_missing_data  = "notBreaching"

  alarm_actions = [aws_sns_topic.alarms.arn]
}
