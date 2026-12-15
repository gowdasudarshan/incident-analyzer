"""Telemetry enrichment: resolves log groups, filters critical logs, fetches metrics & CloudTrail, and scrubs secrets."""

from __future__ import annotations

import json
import os
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

MAX_LOG_CHARS = 10_000
LOGS_INSIGHTS_QUERY = (
    "fields @timestamp, @message "
    "| filter @message like /(?i)(ERROR|CRITICAL|FATAL|Exception|Traceback|OutOfMemory|Timeout)/ "
    "| sort @timestamp desc "
    "| limit 30"
)

# Scrub sensitive tokens/PII before sending telemetry to Bedrock
SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"(?i)(authorization\s*[:=]\s*)[^\s,;]+"), r"\1[REDACTED_AUTH]"),
    (re.compile(r"(?i)((?:password|passwd|secret|api[_-]?key|token)\s*[:=]\s*)[^\s,;\"']+"), r"\1[REDACTED]"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[REDACTED_EMAIL]"),
]


def redact_secrets(text: str) -> str:
    """Redact common credentials, tokens, and email addresses from log lines."""
    redacted = text
    for pattern, replacement in SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def parse_alarm_time(timestamp_str: str | None) -> datetime:
    """Parse CloudWatch alarm ISO timestamp or fall back to current UTC time."""
    if not timestamp_str:
        return datetime.now(timezone.utc)
    normalized = timestamp_str.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def resolve_log_group(alarm: dict[str, Any]) -> str | None:
    """Resolve the CloudWatch Log Group from alarm name overrides or Trigger dimensions."""
    alarm_name = alarm.get("AlarmName", "")
    raw_map = os.getenv("ALARM_LOG_GROUP_MAP", "{}")
    try:
        override_map = json.loads(raw_map)
        if alarm_name in override_map:
            return str(override_map[alarm_name])
    except json.JSONDecodeError:
        pass

    trigger = alarm.get("Trigger") or {}
    namespace = trigger.get("Namespace", "")
    dimensions = {d.get("name"): d.get("value") for d in trigger.get("Dimensions", []) if d.get("name")}

    if namespace == "AWS/Lambda" and "FunctionName" in dimensions:
        return f"/aws/lambda/{dimensions['FunctionName']}"
    if namespace == "AWS/CodeBuild" and "ProjectName" in dimensions:
        return f"/aws/codebuild/{dimensions['ProjectName']}"
    if "LogGroupName" in dimensions:
        return dimensions["LogGroupName"]

    default_lg = os.getenv("DEFAULT_LOG_GROUP", "").strip()
    return default_lg or None


def fetch_critical_logs(
    log_group: str | None,
    alarm_time: datetime,
    logs_client: Any | None = None,
    window_minutes: int = 15,
) -> dict[str, Any]:
    """Query CloudWatch Logs Insights for critical/error lines around the alarm window."""
    if not log_group:
        return {"log_group": None, "line_count": 0, "logs": [], "note": "No log group resolved for alarm."}

    client = logs_client or boto3.client("logs")
    start_ts = int((alarm_time - timedelta(minutes=window_minutes)).timestamp())
    end_ts = int((alarm_time + timedelta(minutes=2)).timestamp())

    try:
        resp = client.start_query(
            logGroupName=log_group,
            startTime=start_ts,
            endTime=end_ts,
            queryString=LOGS_INSIGHTS_QUERY,
            limit=30,
        )
        query_id = resp["queryId"]

        results: list[list[dict[str, str]]] = []
        status = "Running"
        for _ in range(15):
            poll = client.get_query_results(queryId=query_id)
            status = poll.get("status", "Complete")
            if status in {"Complete", "Failed", "Cancelled", "Timeout"}:
                results = poll.get("results", [])
                break
            time.sleep(1)

        deduped: dict[str, dict[str, Any]] = {}
        for row in results:
            fields = {f["field"]: f["value"] for f in row}
            msg = redact_secrets(fields.get("@message", "").strip())
            ts = fields.get("@timestamp", "")
            if not msg:
                continue
            if msg in deduped:
                deduped[msg]["count"] += 1
            else:
                deduped[msg] = {"timestamp": ts, "message": msg, "count": 1}

        lines: list[str] = []
        total_chars = 0
        for item in deduped.values():
            prefix = f"[x{item['count']}] " if item["count"] > 1 else ""
            entry = f"{item['timestamp']} {prefix}{item['message']}"
            if total_chars + len(entry) > MAX_LOG_CHARS:
                break
            lines.append(entry)
            total_chars += len(entry)

        return {
            "log_group": log_group,
            "query_status": status,
            "line_count": len(lines),
            "logs": lines,
        }
    except (ClientError, BotoCoreError) as exc:
        return {"log_group": log_group, "line_count": 0, "logs": [], "error": str(exc)}


def fetch_alarm_metrics(
    alarm: dict[str, Any],
    alarm_time: datetime,
    cw_client: Any | None = None,
    window_minutes: int = 15,
) -> dict[str, Any]:
    """Fetch metric datapoints around the alarm timestamp."""
    trigger = alarm.get("Trigger") or {}
    metric_name = trigger.get("MetricName")
    namespace = trigger.get("Namespace")
    if not metric_name or not namespace:
        return {"metric": None, "datapoints": []}

    dimensions = [
        {"Name": d["name"], "Value": d["value"]}
        for d in trigger.get("Dimensions", [])
        if d.get("name") and d.get("value")
    ]
    client = cw_client or boto3.client("cloudwatch")

    try:
        resp = client.get_metric_data(
            MetricDataQueries=[
                {
                    "Id": "m1",
                    "MetricStat": {
                        "Metric": {
                            "Namespace": namespace,
                            "MetricName": metric_name,
                            "Dimensions": dimensions,
                        },
                        "Period": 60,
                        "Stat": trigger.get("Statistic", "Sum").title(),
                    },
                    "ReturnData": True,
                }
            ],
            StartTime=alarm_time - timedelta(minutes=window_minutes),
            EndTime=alarm_time + timedelta(minutes=2),
        )
        results = resp.get("MetricDataResults", [])
        if not results:
            return {"metric": f"{namespace}/{metric_name}", "datapoints": []}

        pairs = [
            {"timestamp": ts.isoformat(), "value": val}
            for ts, val in zip(results[0].get("Timestamps", []), results[0].get("Values", []))
        ]
        return {"metric": f"{namespace}/{metric_name}", "datapoints": pairs[:15]}
    except (ClientError, BotoCoreError) as exc:
        return {"metric": f"{namespace}/{metric_name}", "datapoints": [], "error": str(exc)}


def fetch_recent_changes(
    alarm_time: datetime,
    ct_client: Any | None = None,
    lookback_minutes: int = 60,
) -> list[dict[str, str]]:
    """Fetch recent CloudTrail events to detect deployments or config changes."""
    client = ct_client or boto3.client("cloudtrail")
    try:
        resp = client.lookup_events(
            StartTime=alarm_time - timedelta(minutes=lookback_minutes),
            EndTime=alarm_time + timedelta(minutes=2),
            MaxResults=15,
        )
        changes: list[dict[str, str]] = []
        for evt in resp.get("Events", []):
            name = evt.get("EventName", "")
            # Filter noisy read-only calls
            if name.startswith(("Get", "List", "Describe", "Lookup", "StartQuery")):
                continue
            changes.append(
                {
                    "time": evt.get("EventTime").isoformat() if evt.get("EventTime") else "",
                    "event": name,
                    "source": evt.get("EventSource", ""),
                    "user": evt.get("Username", "unknown"),
                }
            )
        return changes[:10]
    except (ClientError, BotoCoreError) as exc:
        return [{"error": str(exc)}]


def build_incident_context(
    alarm: dict[str, Any],
    logs_client: Any | None = None,
    cw_client: Any | None = None,
    ct_client: Any | None = None,
) -> dict[str, Any]:
    """Assemble full incident context (alarm metadata, critical logs, metrics, CloudTrail)."""
    alarm_time = parse_alarm_time(alarm.get("StateChangeTime"))
    log_group = resolve_log_group(alarm)

    return {
        "alarm_name": alarm.get("AlarmName", "unknown"),
        "new_state": alarm.get("NewStateValue", "ALARM"),
        "reason": redact_secrets(alarm.get("NewStateReason", "")),
        "state_change_time": alarm_time.isoformat(),
        "log_evidence": fetch_critical_logs(log_group, alarm_time, logs_client=logs_client),
        "metric_evidence": fetch_alarm_metrics(alarm, alarm_time, cw_client=cw_client),
        "recent_cloudtrail_changes": fetch_recent_changes(alarm_time, ct_client=ct_client),
    }
