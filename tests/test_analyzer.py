"""Offline unit tests for Incident Analyzer using unittest.mock."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import analyze  # noqa: E402
import enrich  # noqa: E402
import handler  # noqa: E402


def test_redact_secrets_masks_credentials_and_tokens() -> None:
    raw = "ERROR auth failed for AKIAIOSFODNN7EXAMPLE Bearer secret_tok_123 user=alice@example.com password=supersecret"
    clean = enrich.redact_secrets(raw)
    assert "AKIAIOSFODNN7EXAMPLE" not in clean
    assert "secret_tok_123" not in clean
    assert "alice@example.com" not in clean
    assert "supersecret" not in clean
    assert "[REDACTED_AWS_KEY]" in clean


def test_resolve_log_group_for_lambda_alarm() -> None:
    alarm = {
        "AlarmName": "victim-errors",
        "Trigger": {
            "Namespace": "AWS/Lambda",
            "Dimensions": [{"name": "FunctionName", "value": "incident-analyzer-victim"}],
        },
    }
    assert enrich.resolve_log_group(alarm) == "/aws/lambda/incident-analyzer-victim"


def test_fetch_critical_logs_dedupes_and_redacts() -> None:
    mock_logs = MagicMock()
    mock_logs.start_query.return_value = {"queryId": "q-1"}
    mock_logs.get_query_results.return_value = {
        "status": "Complete",
        "results": [
            [
                {"field": "@timestamp", "value": "2026-12-04 06:00:01"},
                {"field": "@message", "value": "CRITICAL: DB timeout for Bearer abc123"},
            ],
            [
                {"field": "@timestamp", "value": "2026-12-04 06:00:02"},
                {"field": "@message", "value": "CRITICAL: DB timeout for Bearer abc123"},
            ],
        ],
    }

    res = enrich.fetch_critical_logs(
        "/aws/lambda/victim",
        datetime(2026, 12, 4, 6, 0, tzinfo=timezone.utc),
        logs_client=mock_logs,
    )
    assert res["line_count"] == 1
    assert "[x2]" in res["logs"][0]
    assert "abc123" not in res["logs"][0]


def test_analyze_incident_extracts_tool_use() -> None:
    mock_bedrock = MagicMock()
    mock_bedrock.converse.return_value = {
        "output": {
            "message": {
                "content": [
                    {
                        "toolUse": {
                            "toolUseId": "t1",
                            "name": "record_incident_analysis",
                            "input": {
                                "severity": "critical",
                                "root_cause": "Database connection pool exhausted",
                                "evidence": ["CRITICAL: Database connection pool exhausted"],
                                "impact": "Checkout Lambda failing",
                                "confidence": "high",
                                "next_steps": ["Check RDS max_connections and Security Group"],
                            },
                        }
                    }
                ]
            }
        },
        "usage": {"inputTokens": 450, "outputTokens": 120},
    }

    result = analyze.analyze_incident(
        {"alarm_name": "victim-errors", "log_evidence": {"logs": ["CRITICAL: DB"]}},
        bedrock_client=mock_bedrock,
        model_id="amazon.nova-micro-v1:0",
    )
    assert result["analysis"]["severity"] == "critical"
    assert result["analysis"]["confidence"] == "high"
    assert result["telemetry"]["input_tokens"] == 450
    assert result["telemetry"]["estimated_cost_usd"] > 0


def test_lambda_handler_sqs_envelope_and_self_guard() -> None:
    sample_path = Path(__file__).resolve().parent / "sample_sns_alarm.json"
    sns_payload = json.loads(sample_path.read_text(encoding="utf-8"))
    alarm_msg = sns_payload["Records"][0]["Sns"]["Message"]

    sqs_event = {
        "Records": [
            {
                "body": json.dumps({"Type": "Notification", "Message": alarm_msg}),
            }
        ]
    }

    # Self-alarm guard test
    self_ctx = SimpleNamespace(function_name="incident-analyzer-victim")
    self_res = handler.lambda_handler(sqs_event, self_ctx)
    assert self_res["results"][0]["status"] == "ignored_self"

    # Full orchestrated flow with mocks
    other_ctx = SimpleNamespace(function_name="incident-analyzer")
    with (
        patch("notify.is_duplicate_incident", return_value=False),
        patch("enrich.build_incident_context", return_value={"alarm_name": "victim-app-errors", "log_evidence": {"line_count": 1, "logs": ["CRITICAL"]}}),
        patch("analyze.analyze_incident", return_value={"analysis": {"severity": "high", "root_cause": "DB timeout"}, "telemetry": {"model_id": "amazon.nova-micro-v1:0"}}),
        patch("notify.save_incident_record", return_value={"saved": True}),
        patch("notify.send_slack_alert", return_value={"sent": False}),
    ):
        res = handler.lambda_handler(sqs_event, other_ctx)
        assert res["processed_count"] == 1
        assert res["results"][0]["status"] == "analyzed"
        assert res["results"][0]["dynamodb"]["saved"] is True
