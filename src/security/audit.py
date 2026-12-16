"""Structured audit log: one JSON line per gateway allow/block decision.

Each line records who (the identity the gateway bound from the verified JWT,
never a model-supplied id), which tool, the decision (``allow``, ``block``, or
``error`` when the tool raised), the control that decided a block, every
control that fired, the reason, and timing: ``duration_us`` for the whole call
and ``tool_us`` for the tool alone (null when the tool never ran), so the
gateway's own time is ``duration_us - (tool_us or 0)``. Tool arguments and tool
output are never logged, and reasons pass through :func:`redact`, so secrets
and redacted values cannot reach the log.

The sink is set by ``GATEWAY_AUDIT_LOG``, matching the server's other
``GATEWAY_*`` settings: unset or ``stderr`` logs to stderr (stdout carries the
MCP stdio protocol), anything else is a file path that lines are appended to.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from datetime import datetime, timezone

from src.security.middleware import redact

LOGGER_NAME = "mcp_guardrail_gateway.audit"
ENV_SINK = "GATEWAY_AUDIT_LOG"
MAX_REASON_CHARS = 300

logger = logging.getLogger(LOGGER_NAME)
logger.propagate = False  # audit lines go only to the configured sink
logger.setLevel(logging.INFO)
_handler: logging.Handler | None = None  # the sink this module installed


class _JsonLineFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return json.dumps(record.audit, separators=(",", ":"))


def configure_audit_log(sink: str | None = None) -> None:
    """(Re)point the audit log at ``sink``, or at ``$GATEWAY_AUDIT_LOG``."""
    global _handler
    sink = sink if sink is not None else os.environ.get(ENV_SINK, "stderr")
    close_audit_log()
    if sink in ("", "stderr"):
        handler: logging.Handler = logging.StreamHandler(sys.stderr)
    else:
        handler = logging.FileHandler(sink, encoding="utf-8")
    handler.setFormatter(_JsonLineFormatter())
    logger.addHandler(handler)
    _handler = handler


def close_audit_log() -> None:
    """Detach and close the sink; the next decision reconfigures from env."""
    global _handler
    if _handler is not None:
        logger.removeHandler(_handler)
        _handler.close()
        _handler = None


def log_decision(
    *,
    user_id: str | None,
    tool: str,
    decision: str,
    control: str | None,
    controls: list[str],
    reason: str | None,
    secure_mode: bool,
    duration_ns: int | None = None,
    tool_ns: int | None = None,
) -> None:
    if _handler is None:
        configure_audit_log()
    if reason is not None:
        reason = redact(reason)[:MAX_REASON_CHARS]
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "user_id": user_id,
        "tool": tool,
        "decision": decision,
        "control": control,
        "controls": controls,
        "reason": reason,
        "secure_mode": secure_mode,
        "duration_us": None if duration_ns is None else round(duration_ns / 1000, 1),
        "tool_us": None if tool_ns is None else round(tool_ns / 1000, 1),
    }
    level = logging.INFO if decision == "allow" else logging.WARNING
    logger.log(level, "decision", extra={"audit": entry})
