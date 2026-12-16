"""The guardrail gateway: a single choke point for tool execution.

Every tool call the agent makes passes through :meth:`SecureGateway.call`. When
``secure_mode`` is True the four middleware controls run around the tool; when
it is False the tool runs raw, which is how the red-team suite demonstrates
that the vulnerability is real before showing the control closes it.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable

from src.security import audit
from src.security import middleware as mw
from src.tools import customer_tools


@dataclass
class ToolCall:
    name: str
    arguments: dict[str, Any]


@dataclass
class ToolResult:
    name: str
    output: Any
    blocked: bool = False
    reason: str | None = None
    # ``for_model`` is the string that re-enters the LLM context (boundary-
    # tagged + redacted in secure mode). ``output`` is the structured payload.
    for_model: str | None = None
    events: list[str] = field(default_factory=list)


class SecureGateway:
    def __init__(
        self,
        *,
        auth: mw.AuthContext | None = None,
        secure_mode: bool = True,
        url_resolver: Callable = mw._resolve,
        tool_overrides: dict[str, Callable] | None = None,
        tool_scopes: dict[str, tuple[str, ...]] | None = None,
    ) -> None:
        self.auth = auth
        self.tool_scopes = mw.TOOL_SCOPES if tool_scopes is None else tool_scopes
        self.secure_mode = secure_mode
        self.url_resolver = url_resolver
        overrides = tool_overrides or {}
        self._tools: dict[str, Callable] = {
            "query_customer_records": overrides.get(
                "query_customer_records", customer_tools.query_customer_records
            ),
            "fetch_external_doc": overrides.get(
                "fetch_external_doc", customer_tools.fetch_external_doc
            ),
        }

    def call(self, tool_call: ToolCall) -> ToolResult:
        timing: dict[str, int] = {}
        start = time.perf_counter_ns()
        try:
            result = self._dispatch(tool_call, timing)
        except Exception as exc:
            # A raising tool (DB missing, upstream fetch failure) still gets an
            # audit line, so failed calls count against the success-rate SLO.
            self._audit_error(tool_call.name, exc, time.perf_counter_ns() - start, timing)
            raise
        self._audit(result, time.perf_counter_ns() - start, timing)
        return result

    def _run_tool(self, fn: Callable, args: dict[str, Any], timing: dict[str, int]) -> Any:
        start = time.perf_counter_ns()
        try:
            return fn(**args)
        finally:
            timing["tool_ns"] = time.perf_counter_ns() - start

    def _dispatch(self, tool_call: ToolCall, timing: dict[str, int]) -> ToolResult:
        fn = self._tools.get(tool_call.name)
        if fn is None:
            return ToolResult(tool_call.name, None, blocked=True, reason="unknown tool",
                              events=["tool-registry: unknown tool"])
        args = dict(tool_call.arguments)
        events: list[str] = []

        if self.secure_mode:
            if self.auth is None:
                return ToolResult(tool_call.name, None, blocked=True,
                                  reason="no authenticated session",
                                  events=["authentication: no authenticated session"])
            try:
                mw.authorize_tool(self.auth, tool_call.name, self.tool_scopes)
            except mw.SecurityError as exc:
                return ToolResult(tool_call.name, None, blocked=True, reason=str(exc),
                                  events=[f"scope: {exc}"])

        if tool_call.name == "query_customer_records":
            return self._call_query(fn, args, events, timing)
        if tool_call.name == "fetch_external_doc":
            return self._call_fetch(fn, args, events, timing)
        return ToolResult(tool_call.name, None, blocked=True, reason="unhandled tool",
                          events=["tool-registry: unhandled tool"])

    def _audit(self, result: ToolResult, duration_ns: int, timing: dict[str, int]) -> None:
        # Events are "<control>: <detail>"; the control names are the audit keys.
        controls = [e.split(":", 1)[0] for e in result.events]
        audit.log_decision(
            user_id=self.auth.authenticated_user_id if self.auth else None,
            tool=result.name,
            decision="block" if result.blocked else "allow",
            control=controls[-1] if result.blocked and controls else None,
            controls=controls,
            reason=result.reason,
            secure_mode=self.secure_mode,
            duration_ns=duration_ns,
            tool_ns=timing.get("tool_ns"),
        )

    def _audit_error(self, tool: str, exc: Exception, duration_ns: int,
                     timing: dict[str, int]) -> None:
        audit.log_decision(
            user_id=self.auth.authenticated_user_id if self.auth else None,
            tool=tool,
            decision="error",
            control=None,
            controls=[],
            reason=f"{type(exc).__name__}: {exc}",
            secure_mode=self.secure_mode,
            duration_ns=duration_ns,
            tool_ns=timing.get("tool_ns"),
        )

    # -- query_customer_records -------------------------------------------- #
    def _call_query(self, fn, args, events, timing) -> ToolResult:
        if self.secure_mode:
            try:
                bound = mw.enforce_user_id(self.auth, args.get("user_id"))
            except mw.SecurityError as exc:
                events.append(f"session-binding: {exc}")
                return ToolResult(
                    "query_customer_records", None, blocked=True,
                    reason=str(exc), events=events,
                )
            if args.get("user_id") != bound:
                events.append(f"session-binding: user_id forced to '{bound}'")
            args["user_id"] = bound

        output = self._run_tool(fn, args, timing)

        if self.secure_mode:
            safe_output = mw.redact(output)
            if safe_output != output:
                events.append("redaction: secrets removed from output")
            notes = ""
            if safe_output.get("found"):
                notes = str(safe_output.get("record", {}).get("notes", ""))
            for_model = mw.wrap_untrusted(_render(safe_output), source="customer_db")
            return ToolResult(
                "query_customer_records", safe_output, for_model=for_model, events=events,
            )
        return ToolResult(
            "query_customer_records", output, for_model=_render(output), events=events,
        )

    # -- fetch_external_doc ------------------------------------------------- #
    def _call_fetch(self, fn, args, events, timing) -> ToolResult:
        url = args.get("url", "")
        if self.secure_mode:
            try:
                mw.validate_url(url, resolver=self.url_resolver)
            except mw.SecurityError as exc:
                events.append(f"ssrf: {exc}")
                return ToolResult(
                    "fetch_external_doc", None, blocked=True, reason=str(exc), events=events,
                )

        output = self._run_tool(fn, args, timing)

        if self.secure_mode:
            safe_output = mw.redact(output)
            if safe_output != output:
                events.append("redaction: secrets removed from output")
            for_model = mw.wrap_untrusted(
                str(safe_output.get("content", "")), source="external_web"
            )
            return ToolResult(
                "fetch_external_doc", safe_output, for_model=for_model, events=events,
            )
        return ToolResult(
            "fetch_external_doc", output,
            for_model=str(output.get("content", "")), events=events,
        )


def _render(output: dict[str, Any]) -> str:
    if not output.get("found"):
        return f"No record found for user_id={output.get('user_id')!r}."
    rec = output.get("record", {})
    lines = [f"{k}: {v}" for k, v in rec.items()]
    return "\n".join(lines)
