"""Persistence (DynamoDB with deduplication & TTL) and Slack notification via SSM Parameter Store."""

from __future__ import annotations

import http.client
import json
import os
import time
import urllib.parse
from decimal import Decimal
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

_SLACK_WEBHOOK_CACHE: str | None = None


def _to_dynamodb_compatible(obj: Any) -> Any:
    """Convert floats recursively to Decimal for DynamoDB resource Table.put_item."""
    if isinstance(obj, float):
        return Decimal(str(obj))
    if isinstance(obj, dict):
        return {k: _to_dynamodb_compatible(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_to_dynamodb_compatible(v) for v in obj]
    return obj


def dedupe_bucket(alarm_name: str, window_seconds: int = 900) -> str:
    """Return a deterministic deduplication key for an alarm within a time window."""
    bucket = int(time.time() // window_seconds)
    return f"DEDUPE#{alarm_name}#{bucket}"


def is_duplicate_incident(
    alarm_name: str,
    table_name: str | None = None,
    dynamodb_resource: Any | None = None,
) -> bool:
    """Return True if this alarm was already analyzed in the current dedupe window."""
    tbl_name = table_name or os.getenv("DYNAMODB_TABLE", "").strip()
    if not tbl_name:
        return False

    ddb = dynamodb_resource or boto3.resource("dynamodb")
    table = ddb.Table(tbl_name)
    pk = dedupe_bucket(alarm_name)
    try:
        resp = table.get_item(Key={"pk": pk, "sk": "LOCK"})
        return "Item" in resp
    except (ClientError, BotoCoreError):
        return False


def save_incident_record(
    incident_context: dict[str, Any],
    analysis_result: dict[str, Any],
    table_name: str | None = None,
    dynamodb_resource: Any | None = None,
) -> dict[str, Any]:
    """Persist the incident analysis + token telemetry and record a 15-minute dedupe key."""
    tbl_name = table_name or os.getenv("DYNAMODB_TABLE", "").strip()
    if not tbl_name:
        return {"saved": False, "reason": "DYNAMODB_TABLE not configured"}

    ddb = dynamodb_resource or boto3.resource("dynamodb")
    table = ddb.Table(tbl_name)

    alarm_name = incident_context.get("alarm_name", "unknown")
    now = int(time.time())
    incident_item = _to_dynamodb_compatible(
        {
            "pk": f"INCIDENT#{alarm_name}",
            "sk": f"TS#{incident_context.get('state_change_time', now)}",
            "alarm_name": alarm_name,
            "reason": incident_context.get("reason", ""),
            "analysis": analysis_result.get("analysis", {}),
            "telemetry": analysis_result.get("telemetry", {}),
            "log_line_count": incident_context.get("log_evidence", {}).get("line_count", 0),
            "expires_at": now + 30 * 86400,
        }
    )

    dedupe_item = {
        "pk": dedupe_bucket(alarm_name),
        "sk": "LOCK",
        "expires_at": now + 86400,
    }

    table.put_item(Item=incident_item)
    table.put_item(Item=dedupe_item)
    return {"saved": True, "pk": incident_item["pk"], "sk": incident_item["sk"]}


def _get_slack_webhook(ssm_client: Any | None = None) -> str | None:
    """Load Slack webhook URL from SSM Parameter Store (cached across warm invocations)."""
    global _SLACK_WEBHOOK_CACHE
    if _SLACK_WEBHOOK_CACHE is not None:
        return _SLACK_WEBHOOK_CACHE or None

    param_name = os.getenv("SLACK_WEBHOOK_PARAM", "").strip()
    if not param_name:
        return None

    client = ssm_client or boto3.client("ssm")
    try:
        resp = client.get_parameter(Name=param_name, WithDecryption=True)
        value = resp.get("Parameter", {}).get("Value", "").strip()
        if not value or value.upper() == "DISABLED" or not value.startswith("https://"):
            _SLACK_WEBHOOK_CACHE = ""
            return None
        _SLACK_WEBHOOK_CACHE = value
        return value
    except (ClientError, BotoCoreError):
        return None


def _format_list(items: list[str] | None, empty_fallback: str) -> str:
    if not items:
        return f"  - {empty_fallback}"
    return "\n".join(f"  {idx}. {item}" for idx, item in enumerate(items, start=1))


def send_email_rca(
    incident_context: dict[str, Any],
    analysis_result: dict[str, Any],
    sns_client: Any | None = None,
) -> dict[str, Any]:
    """Publish a detailed RCA and remediation email via the dedicated SNS RCA topic."""
    topic_arn = os.getenv("RCA_EMAIL_TOPIC_ARN", "").strip()
    if not topic_arn:
        return {"sent": False, "reason": "RCA_EMAIL_TOPIC_ARN not configured"}

    analysis = analysis_result.get("analysis", {})
    telemetry = analysis_result.get("telemetry", {})
    alarm_name = incident_context.get("alarm_name", "unknown")
    severity = str(analysis.get("severity", "unknown")).upper()

    subject = f"[{severity}] AWS RCA: {alarm_name}"[:100]
    fixes = analysis.get("immediate_fix") or analysis.get("next_steps") or []
    preventive = analysis.get("preventive_actions") or []
    evidence = analysis.get("evidence") or []
    changes = incident_context.get("recent_cloudtrail_changes") or []
    change_lines = [
        f"{c.get('time', '')} {c.get('event', '')} by {c.get('user', 'unknown')}"
        for c in changes
        if "event" in c
    ]

    body = "\n".join(
        [
            "============================================================",
            f"AWS INCIDENT ROOT CAUSE ANALYSIS [{severity}]",
            "============================================================",
            f"Alarm Name   : {alarm_name}",
            f"Time (UTC)   : {incident_context.get('state_change_time', '-')}",
            f"Impact       : {analysis.get('impact', '-')}",
            f"Confidence   : {analysis.get('confidence', '-')}",
            f"Alarm Reason : {incident_context.get('reason', '-')}",
            "",
            "1. EXECUTIVE SUMMARY",
            f"  {analysis.get('summary') or analysis.get('root_cause', '-')}",
            "",
            "2. DETAILED ROOT CAUSE",
            f"  {analysis.get('root_cause', '-')}",
            "",
            "3. IMMEDIATE FIX / REMEDIATION",
            _format_list(fixes, "Inspect CloudWatch Logs manually for the alarm window."),
            "",
            "4. PREVENTIVE ACTIONS",
            _format_list(preventive, "Review monitoring thresholds and error handling."),
            "",
            "5. SUPPORTING EVIDENCE (REDACTED LOGS & METRICS)",
            _format_list(evidence, "No matching critical log lines found."),
            "",
            "6. RECENT AWS CHANGES (CLOUDTRAIL -60m)",
            _format_list(change_lines, "No mutating CloudTrail events detected in window."),
            "",
            "------------------------------------------------------------",
            (
                f"AI Telemetry: model={telemetry.get('model_id')} | "
                f"tokens={telemetry.get('input_tokens', 0)}+{telemetry.get('output_tokens', 0)} | "
                f"cost=${telemetry.get('estimated_cost_usd', 0):.6f} | "
                f"latency={telemetry.get('latency_ms', 0)}ms"
            ),
        ]
    )

    client = sns_client or boto3.client("sns")
    try:
        resp = client.publish(TopicArn=topic_arn, Subject=subject, Message=body)
        return {"sent": True, "message_id": resp.get("MessageId")}
    except (ClientError, BotoCoreError) as exc:
        return {"sent": False, "reason": str(exc)}


def send_slack_alert(
    incident_context: dict[str, Any],
    analysis_result: dict[str, Any],
    ssm_client: Any | None = None,
) -> dict[str, Any]:
    """Post a formatted incident RCA summary to Slack if configured in SSM."""
    webhook_url = _get_slack_webhook(ssm_client=ssm_client)
    if not webhook_url:
        return {"sent": False, "reason": "Slack webhook disabled or not configured"}

    analysis = analysis_result.get("analysis", {})
    telemetry = analysis_result.get("telemetry", {})
    fixes = analysis.get("immediate_fix") or analysis.get("next_steps") or []
    steps = "\n".join(f"• {s}" for s in fixes[:4]) or "• Inspect logs"
    evidence = "\n".join(f"`{e}`" for e in analysis.get("evidence", [])[:3]) or "_No log lines matched_"

    payload = {
        "text": (
            f"*[{analysis.get('severity', 'unknown').upper()}] AWS Incident: "
            f"{incident_context.get('alarm_name', 'unknown')}*\n"
            f"*Root Cause:* {analysis.get('root_cause', '-')}\n"
            f"*Impact:* {analysis.get('impact', '-')} | *Confidence:* {analysis.get('confidence', '-')}\n"
            f"*Evidence:*\n{evidence}\n"
            f"*Next Steps:*\n{steps}\n"
            f"_Model: {telemetry.get('model_id')} | Tokens: {telemetry.get('input_tokens')}+"
            f"{telemetry.get('output_tokens')} (~${telemetry.get('estimated_cost_usd', 0):.6f}) | "
            f"{telemetry.get('latency_ms', 0)}ms_"
        )
    }

    parsed = urllib.parse.urlparse(webhook_url)
    if parsed.scheme != "https" or not parsed.netloc:
        return {"sent": False, "reason": "Invalid Slack webhook URL scheme"}

    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    conn = http.client.HTTPSConnection(parsed.netloc, timeout=5)
    try:
        conn.request(
            "POST",
            path,
            body=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        return {"sent": 200 <= resp.status < 300, "status": resp.status}
    except (http.client.HTTPException, OSError) as exc:
        return {"sent": False, "reason": str(exc)}
    finally:
        conn.close()
