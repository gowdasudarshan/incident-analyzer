"""Lambda entry point: parses SQS/SNS CloudWatch Alarm events and orchestrates RCA."""

from __future__ import annotations

import json
import logging
from typing import Any

try:
    from . import analyze, enrich, notify
except ImportError:
    import analyze
    import enrich
    import notify

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)


def _extract_alarms(event: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract CloudWatch Alarm JSON payloads from SQS->SNS, direct SNS, or raw test events."""
    alarms: list[dict[str, Any]] = []

    if "Records" in event:
        for record in event["Records"]:
            # SQS event wrapping SNS envelope
            if "body" in record:
                body = json.loads(record["body"]) if isinstance(record["body"], str) else record["body"]
                raw_msg = body.get("Message", body)
                alarm = json.loads(raw_msg) if isinstance(raw_msg, str) else raw_msg
                if isinstance(alarm, dict):
                    alarms.append(alarm)
            # Direct SNS event
            elif "Sns" in record:
                raw_msg = record["Sns"].get("Message", "{}")
                alarm = json.loads(raw_msg) if isinstance(raw_msg, str) else raw_msg
                if isinstance(alarm, dict):
                    alarms.append(alarm)
    elif "AlarmName" in event:
        alarms.append(event)

    return alarms


def _is_self_alarm(alarm: dict[str, Any], context: Any) -> bool:
    """Prevent infinite recursion if an alarm targets the analyzer Lambda itself."""
    fn_name = getattr(context, "function_name", None)
    if not fn_name:
        return False
    dims = (alarm.get("Trigger") or {}).get("Dimensions", [])
    return any(d.get("name") == "FunctionName" and d.get("value") == fn_name for d in dims)


def lambda_handler(event: dict[str, Any], context: Any = None) -> dict[str, Any]:
    """AWS Lambda handler supporting SQS batch partial failures and direct test invokes."""
    alarms = _extract_alarms(event)
    processed: list[dict[str, Any]] = []

    for alarm in alarms:
        alarm_name = alarm.get("AlarmName", "unknown")
        new_state = alarm.get("NewStateValue", "ALARM")

        if new_state != "ALARM":
            logger.info("Ignoring non-ALARM state (%s) for %s.", new_state, alarm_name)
            processed.append({"alarm": alarm_name, "status": f"ignored_{new_state.lower()}"})
            continue

        if _is_self_alarm(alarm, context):
            logger.warning("Ignoring self-triggered alarm for %s to prevent recursion.", alarm_name)
            processed.append({"alarm": alarm_name, "status": "ignored_self"})
            continue

        if notify.is_duplicate_incident(alarm_name):
            logger.info("Skipping duplicate alarm %s within dedupe window.", alarm_name)
            processed.append({"alarm": alarm_name, "status": "deduped"})
            continue

        incident_ctx = enrich.build_incident_context(alarm)
        analysis_res = analyze.analyze_incident(incident_ctx)
        ddb_res = notify.save_incident_record(incident_ctx, analysis_res)
        email_res = notify.send_email_rca(incident_ctx, analysis_res)
        slack_res = notify.send_slack_alert(incident_ctx, analysis_res)

        logger.info("Completed RCA for %s: %s", alarm_name, json.dumps(analysis_res.get("telemetry", {})))
        processed.append(
            {
                "alarm": alarm_name,
                "status": "analyzed",
                "analysis": analysis_res["analysis"],
                "telemetry": analysis_res["telemetry"],
                "dynamodb": ddb_res,
                "email": email_res,
                "slack": slack_res,
            }
        )

    return {"processed_count": len(processed), "results": processed}
