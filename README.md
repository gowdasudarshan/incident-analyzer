# AI Incident Analyzer on AWS (Serverless AIOps)

Event-driven AWS incident root-cause analyzer built with **Python 3.12 Lambda, SNS, SQS (+DLQ), Amazon Bedrock (`converse()` Tool Use), DynamoDB, Terraform, and GitHub Actions OIDC**.

Idle cost: **`$0.00/hour`** (100% pay-per-use serverless).

## Architecture

```text
Victim Lambda ─▶ CloudWatch Logs ─(Metric Filter: CRITICAL/ERROR/FATAL)─┐
              └─ CloudWatch Metrics ────────────────────────────────────┴─▶ CloudWatch Alarm
                                                                                  │
   ┌──────────────────────────────────────────────────────────────────────────────┘
   ▼
  SNS ─▶ SQS (15s delay + DLQ) ─▶ Analyzer Lambda (Python 3.12)
                                      │
        ┌─────────────────────────────┼─────────────────────────────┐
        ▼                             ▼                             ▼
  Enrich (Logs Insights,       Redact Secrets &              DynamoDB (15m dedupe
  Metrics, CloudTrail) ──▶     Bedrock converse() ──▶    + token cost + TTL)
                               (Tool Use JSON)           + Slack (SSM Parameter)
```

---

## Step 1: Create a Separate GitHub Repo & Push

1. On GitHub, create a new empty repository named **`incident-analyzer`** (leave README/.gitignore unchecked).
2. Push from `d:\aws-poc\incident-analyzer`:
   ```powershell
   cd d:\aws-poc\incident-analyzer
   git init
   git branch -M main
   git add .
   git commit -m "Initial AI Incident Analyzer (Phases 1-4)"
   git remote add origin https://github.com/gowdasudarshan/incident-analyzer.git
   git push -u origin main
   ```

---

## Step 2: One-Time Bootstrap (`infra/bootstrap`)

Reuses your existing GitHub OIDC provider in AWS account `658483440502`:

```powershell
cd d:\aws-poc\incident-analyzer\infra\bootstrap
terraform init
terraform apply -var="github_repo=gowdasudarshan/incident-analyzer" -var="aws_region=us-east-1"
```

Add the outputs to **GitHub → `incident-analyzer` → Settings → Secrets and variables → Actions**:
- **Secret** `AWS_ROLE_ARN` = `github_actions_role_arn`
- **Variable** `TF_STATE_BUCKET` = `tf_state_bucket`
- **Variable** `AWS_REGION` = `us-east-1`
- *(Optional)* **Variable** `BEDROCK_MODEL_ID` = `amazon.nova-micro-v1:0` *(or `us.meta.llama3-1-8b-instruct-v1:0`)*

---

## Step 3: Trigger End-to-End Real Failure Test

Once GitHub Actions deploys the stack:

1. **Inject a realistic critical error in the victim app:**
   ```powershell
   aws lambda invoke --region us-east-1 --function-name incident-analyzer-victim --payload '{"mode":"auth_error"}' response.json
   ```
   *(Try `"db_timeout"`, `"oom"`, or `"auth_error"`.)*
2. **Wait ~60–90 seconds** for the CloudWatch Alarm → SNS → SQS (15s delay) → Analyzer Lambda → Bedrock pipeline to run.
3. **Inspect the AI root-cause analysis in DynamoDB & CloudWatch Logs:**
   ```powershell
   aws dynamodb scan --region us-east-1 --table-name incident-analyzer-records
   aws logs tail /aws/lambda/incident-analyzer --region us-east-1 --since 10m
   ```

## Step 4: Optional Slack Webhook
```powershell
aws ssm put-parameter --region us-east-1 --name "/incident-analyzer/slack-webhook-url" --type SecureString --value "https://hooks.slack.com/services/..." --overwrite
```

## Cleanup
Run **GitHub → Actions → Destroy Incident Analyzer → Run workflow** whenever you want to tear down all resources.
