"""Realistic 'victim app' Lambda to generate critical errors & logs for E2E RCA testing."""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)


def lambda_handler(event: dict[str, Any], context: Any = None) -> dict[str, Any]:
    """Simulate realistic production failures based on `event['mode']`."""
    mode = (event or {}).get("mode", "db_timeout")
    logger.info("Processing checkout order request with mode=%s", mode)

    if mode == "ok":
        return {"statusCode": 200, "body": "Checkout healthy"}

    if mode == "auth_error":
        # Deliberately includes a fake token to verify PII/secret redaction in enrich.py
        logger.error("ERROR: Payment gateway returned 401 Unauthorized for Authorization: Bearer tok_live_secret999")
        raise PermissionError("Upstream payment API rejected token")

    if mode == "oom":
        logger.critical("FATAL: Memory limit exceeded while processing batch #4821 (used=510MB/512MB)")
        raise MemoryError("Batch processor ran out of memory")

    # Default: db_timeout
    logger.critical("CRITICAL: Database connection pool exhausted (host=prod-rds.internal, timeout=5000ms)")
    raise RuntimeError("Database connection timeout after 5000ms")
