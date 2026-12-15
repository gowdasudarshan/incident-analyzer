"""Bedrock Converse API analyzer with structured Tool Use output and cost tracking."""

from __future__ import annotations

import json
import os
import time
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

DEFAULT_MODEL_ID = "amazon.nova-micro-v1:0"

# Approximate on-demand USD per 1M tokens for common Bedrock models (us-east-1)
MODEL_PRICING_PER_1M: dict[str, tuple[float, float]] = {
    "amazon.nova-micro-v1:0": (0.035, 0.14),
    "amazon.nova-lite-v1:0": (0.06, 0.24),
    "meta.llama3-1-8b-instruct-v1:0": (0.22, 0.22),
    "us.meta.llama3-1-8b-instruct-v1:0": (0.22, 0.22),
    "mistral.mistral-large-2407-v1:0": (2.00, 6.00),
}

ANALYSIS_TOOL_SPEC: dict[str, Any] = {
    "tools": [
        {
            "toolSpec": {
                "name": "record_incident_analysis",
                "description": "Record the structured root-cause analysis for an AWS CloudWatch incident.",
                "inputSchema": {
                    "json": {
                        "type": "object",
                        "properties": {
                            "severity": {
                                "type": "string",
                                "enum": ["critical", "high", "medium", "low"],
                            },
                            "summary": {
                                "type": "string",
                                "description": "2-sentence executive summary of the incident and impact.",
                            },
                            "root_cause": {
                                "type": "string",
                                "description": "Detailed technical root cause grounded strictly in logs, metrics, and CloudTrail.",
                            },
                            "evidence": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Exact log lines, stack traces, timestamps, or CloudTrail events.",
                            },
                            "impact": {
                                "type": "string",
                                "description": "Which service, function, or workflow is impacted and how.",
                            },
                            "confidence": {
                                "type": "string",
                                "enum": ["high", "medium", "low"],
                            },
                            "immediate_fix": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Exact step-by-step fix (commands, config/code changes) to resolve the incident now.",
                            },
                            "preventive_actions": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Long-term architectural or monitoring improvements to prevent recurrence.",
                            },
                        },
                        "required": [
                            "severity",
                            "summary",
                            "root_cause",
                            "evidence",
                            "impact",
                            "confidence",
                            "immediate_fix",
                            "preventive_actions",
                        ],
                    }
                },
            }
        }
    ],
    "toolChoice": {"auto": {}},
}

SYSTEM_PROMPT = (
    "You are an expert AWS Site Reliability Engineer analyzing a CloudWatch incident. "
    "Examine the alarm details, critical log lines, metric datapoints, and recent CloudTrail events. "
    "Always call the `record_incident_analysis` tool with your findings. "
    "Ground your root_cause strictly in the provided evidence—cite exact error messages or timestamps. "
    "If no critical error logs or metric spikes exist, set confidence to 'low' and state what telemetry is missing."
)


def estimate_cost_usd(model_id: str, input_tokens: int, output_tokens: int) -> float:
    """Estimate Bedrock token cost in USD."""
    in_rate, out_rate = MODEL_PRICING_PER_1M.get(model_id, (0.25, 0.50))
    cost = (input_tokens * in_rate + output_tokens * out_rate) / 1_000_000
    return round(cost, 6)


def _extract_structured_analysis(response: dict[str, Any]) -> dict[str, Any]:
    """Extract toolUse payload from Bedrock converse response, with JSON text fallback."""
    content_blocks = response.get("output", {}).get("message", {}).get("content", [])
    for block in content_blocks:
        if "toolUse" in block:
            return dict(block["toolUse"].get("input", {}))

    # Fallback: parse raw text JSON if model answered in text instead of invoking the tool
    raw_text = "\n".join(b.get("text", "") for b in content_blocks if "text" in b).strip()
    cleaned = raw_text.removeprefix("```json").removeprefix("```").removesuffix("```").strip()
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    return {
        "severity": "medium",
        "root_cause": raw_text or "Model returned unstructured output.",
        "evidence": [],
        "impact": "See alarm details.",
        "confidence": "low",
        "next_steps": ["Inspect CloudWatch Logs manually for the reported alarm window."],
    }


def analyze_incident(
    incident_context: dict[str, Any],
    bedrock_client: Any | None = None,
    model_id: str | None = None,
) -> dict[str, Any]:
    """Send enriched telemetry to Amazon Bedrock Converse API and return structured RCA + metrics."""
    resolved_model = model_id or os.getenv("BEDROCK_MODEL_ID", DEFAULT_MODEL_ID)
    client = bedrock_client or boto3.client("bedrock-runtime")

    user_message = (
        "Analyze this AWS incident and call `record_incident_analysis`:\n\n"
        + json.dumps(incident_context, indent=2, default=str)
    )

    start = time.monotonic()
    try:
        response = client.converse(
            modelId=resolved_model,
            system=[{"text": SYSTEM_PROMPT}],
            messages=[{"role": "user", "content": [{"text": user_message}]}],
            toolConfig=ANALYSIS_TOOL_SPEC,
            inferenceConfig={"temperature": 0.1, "maxTokens": 1200},
        )
        latency_ms = int((time.monotonic() - start) * 1000)
        usage = response.get("usage", {})
        in_tokens = int(usage.get("inputTokens", 0))
        out_tokens = int(usage.get("outputTokens", 0))

        analysis = _extract_structured_analysis(response)
        return {
            "analysis": analysis,
            "telemetry": {
                "model_id": resolved_model,
                "input_tokens": in_tokens,
                "output_tokens": out_tokens,
                "latency_ms": latency_ms,
                "estimated_cost_usd": estimate_cost_usd(resolved_model, in_tokens, out_tokens),
            },
        }
    except (ClientError, BotoCoreError) as exc:
        latency_ms = int((time.monotonic() - start) * 1000)
        return {
            "analysis": {
                "severity": "high",
                "summary": f"Automated Bedrock RCA was unavailable ({exc}); raw critical logs attached.",
                "root_cause": f"Bedrock analysis unavailable: {exc}",
                "evidence": incident_context.get("log_evidence", {}).get("logs", [])[:3],
                "impact": incident_context.get("alarm_name", "unknown"),
                "confidence": "low",
                "immediate_fix": ["Inspect the attached log lines and verify Bedrock model access/permissions."],
                "preventive_actions": ["Configure a DLQ alarm and verify Bedrock access in target region."],
            },
            "telemetry": {
                "model_id": resolved_model,
                "input_tokens": 0,
                "output_tokens": 0,
                "latency_ms": latency_ms,
                "estimated_cost_usd": 0.0,
                "error": str(exc),
            },
        }
