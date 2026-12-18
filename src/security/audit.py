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
MCP stdio protocol), anything else is a file path that lines are appended to. Each entry links to
the prior entry with a SHA-256 hash of its canonical JSON. Existing files are
verified before appending. The chain detects edits, deletions and reordering;
a trusted head stored outside the log also detects truncation.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from threading import RLock

from src.security.middleware import redact

LOGGER_NAME = "mcp_guardrail_gateway.audit"
ENV_SINK = "GATEWAY_AUDIT_LOG"
MAX_REASON_CHARS = 300
GENESIS = "0" * 64

logger = logging.getLogger(LOGGER_NAME)
logger.propagate = False  # audit lines go only to the configured sink
logger.setLevel(logging.INFO)
_handler: logging.Handler | None = None  # the sink this module installed
_lock = RLock()
_head = GENESIS
_stderr_head = GENESIS


def _digest(entry: dict) -> str:
    canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_chain(lines, head: str | None = None) -> str:
    """Verify JSON lines and optionally compare against a trusted head."""
    previous = GENESIS
    index = 0
    for index, line in enumerate(lines, 1):
        try:
            entry = json.loads(line)
            claimed = entry.pop("hash")
        except (ValueError, TypeError, KeyError, AttributeError) as error:
            raise ValueError(f"Malformed audit record at line {index}") from error
        if entry.get("previous_hash") != previous:
            raise ValueError(f"Broken audit chain at line {index}")
        if claimed != _digest(entry):
            raise ValueError(f"Invalid audit digest at line {index}")
        previous = claimed
    if head is not None and previous != head:
        raise ValueError(f"Audit head differs from the trusted checkpoint after line {index}")
    return previous


class _JsonLineFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return json.dumps(record.audit, separators=(",", ":"))


def configure_audit_log(sink: str | None = None) -> None:
    """(Re)point the audit log at ``sink``, or at ``$GATEWAY_AUDIT_LOG``."""
    global _handler, _head
    sink = sink if sink is not None else os.environ.get(ENV_SINK, "stderr")
    with _lock:
        if sink in ("", "stderr"):
            handler: logging.Handler = logging.StreamHandler(sys.stderr)
            head = _stderr_head
        else:
            head = GENESIS
            path = Path(sink)
            if path.is_file():
                with path.open("rb") as lines:
                    head = verify_chain(lines)
                    if lines.tell():
                        lines.seek(-1, os.SEEK_END)
                        if lines.read(1) != b"\n":
                            raise ValueError("Malformed audit record at final line: missing newline")
            handler = logging.FileHandler(sink, encoding="utf-8")
        close_audit_log()
        handler.setFormatter(_JsonLineFormatter())
        logger.addHandler(handler)
        _handler = handler
        _head = head


def close_audit_log() -> None:
    """Detach and close the sink; the next decision reconfigures from env."""
    global _handler
    with _lock:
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
    if reason is not None:
        reason = redact(reason)[:MAX_REASON_CHARS]
    entry = {
        "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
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
    global _head, _stderr_head
    with _lock:
        if _handler is None:
            configure_audit_log()
        entry["previous_hash"] = _head
        entry["hash"] = _digest(entry)
        logger.log(level, "decision", extra={"audit": entry})
        _head = entry["hash"]
        if not isinstance(_handler, logging.FileHandler):
            _stderr_head = _head
