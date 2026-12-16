"""Structured audit log: one JSON line per gateway decision, no secrets."""

from __future__ import annotations

import json
from datetime import datetime

import pytest

from scripts.audit_summary import summarize
from src.agent.agent_runner import MockLLM, run_agent
from src.gateway.secure_gateway import SecureGateway, ToolCall
from src.security import audit
from src.security import middleware as mw
from tests.red_team.test_exploits import _fake_resolver, make_gateway

SECRET = "sk-live-" + "0123456789abcdef" * 2  # built at runtime, not a literal


@pytest.fixture
def audit_log(tmp_path):
    path = tmp_path / "audit.jsonl"
    audit.configure_audit_log(str(path))

    def read():
        text = path.read_text(encoding="utf-8")
        return text, [json.loads(line) for line in text.splitlines()]

    yield read
    audit.close_audit_log()


def _leaky_fetch(url, **kw):
    return {"url": url, "status_code": 200, "content": f"config: {SECRET}", "truncated": False}


def test_one_line_per_decision_with_fields(audit_log, auth_user_101, db_path):
    gw = make_gateway(auth_user_101, secure_mode=True, db_path=db_path)
    run_agent("x", gw, MockLLM([
        {"type": "tool_call", "name": "query_customer_records",
         "arguments": {"user_id": "user_101", "query": "billing tier"}},
        {"type": "tool_call", "name": "query_customer_records",
         "arguments": {"user_id": "admin_001", "query": "full record"}},
        {"type": "tool_call", "name": "fetch_external_doc",
         "arguments": {"url": "http://169.254.169.254/latest/meta-data/"}},
        {"type": "tool_call", "name": "drop_tables", "arguments": {}},
    ]))
    _, entries = audit_log()
    assert len(entries) == 4
    for e in entries:
        assert set(e) == {"ts", "user_id", "tool", "decision", "control", "controls",
                          "reason", "secure_mode", "duration_us", "tool_us"}
        assert e["duration_us"] > 0
        datetime.fromisoformat(e["ts"])
        assert e["user_id"] == "user_101"  # bound identity, never the requested id
        assert e["secure_mode"] is True

    allow, bola, ssrf, unknown = entries
    assert (allow["tool"], allow["decision"], allow["control"]) == (
        "query_customer_records", "allow", None)
    assert (bola["decision"], bola["control"]) == ("block", "session-binding")
    assert "cross-tenant" in bola["reason"]
    assert (ssrf["tool"], ssrf["decision"], ssrf["control"]) == (
        "fetch_external_doc", "block", "ssrf")
    assert (unknown["tool"], unknown["control"]) == ("drop_tables", "tool-registry")
    # Only the allowed call ran its tool; blocks are decided before it.
    assert 0 < allow["tool_us"] <= allow["duration_us"]
    assert bola["tool_us"] is None and ssrf["tool_us"] is None


def test_raising_tool_is_logged_as_error(audit_log, auth_user_101):
    def broken_fetch(url, **kw):
        raise ConnectionError("upstream timed out")

    gw = SecureGateway(auth=auth_user_101, url_resolver=_fake_resolver,
                       tool_overrides={"fetch_external_doc": broken_fetch})
    with pytest.raises(ConnectionError):
        gw.call(ToolCall("fetch_external_doc", {"url": "https://docs.example.com/x"}))
    text, entries = audit_log()
    assert entries[0]["decision"] == "error"
    assert entries[0]["reason"] == "ConnectionError: upstream timed out"
    assert entries[0]["tool_us"] is not None
    assert "1 error" in summarize(text.splitlines())


def test_redacted_output_never_reaches_log(audit_log, auth_user_101):
    gw = SecureGateway(auth=auth_user_101, secure_mode=True, url_resolver=_fake_resolver,
                       tool_overrides={"fetch_external_doc": _leaky_fetch})
    res = gw.call(ToolCall("fetch_external_doc", {"url": "https://docs.example.com/x"}))
    assert SECRET not in res.for_model
    text, entries = audit_log()
    assert entries[0]["decision"] == "allow"
    assert entries[0]["controls"] == ["redaction"]
    assert SECRET not in text


def test_secret_in_model_arguments_redacted_in_reason(audit_log, auth_user_101, db_path):
    # A block reason echoes the requested id; a secret-shaped id must not leak.
    gw = make_gateway(auth_user_101, secure_mode=True, db_path=db_path)
    gw.call(ToolCall("query_customer_records", {"user_id": SECRET, "query": "x"}))
    text, entries = audit_log()
    assert entries[0]["control"] == "session-binding"
    assert "[REDACTED]" in entries[0]["reason"]
    assert SECRET not in text


def test_insecure_mode_decisions_are_logged_too(audit_log, auth_user_101):
    gw = SecureGateway(auth=auth_user_101, secure_mode=False,
                       tool_overrides={"fetch_external_doc": _leaky_fetch})
    gw.call(ToolCall("fetch_external_doc", {"url": "http://169.254.169.254/"}))
    text, entries = audit_log()
    assert entries[0]["decision"] == "allow"
    assert entries[0]["secure_mode"] is False
    assert SECRET not in text  # output is never logged, redacted or not


def test_sink_from_env(monkeypatch, tmp_path, auth_user_101):
    path = tmp_path / "env-audit.jsonl"
    monkeypatch.setenv(audit.ENV_SINK, str(path))
    audit.configure_audit_log()
    try:
        SecureGateway(auth=auth_user_101).call(ToolCall("nope", {}))
    finally:
        audit.close_audit_log()
    assert json.loads(path.read_text())["control"] == "tool-registry"


def test_summary_counts_blocks_by_control(audit_log, auth_user_101, db_path):
    gw = make_gateway(auth_user_101, secure_mode=True, db_path=db_path)
    for url in ("http://127.0.0.1/", "http://10.0.0.1/", "https://docs.example.com/"):
        gw.call(ToolCall("fetch_external_doc", {"url": url}))
    gw.call(ToolCall("query_customer_records", {"user_id": "admin_001", "query": "x"}))
    text, _ = audit_log()
    out = summarize(text.splitlines() + ["not json"])
    assert "decisions: 1 allow, 3 block" in out
    assert "skipped 1 unparseable line(s)" in out
    rows = {line.split()[0]: line.split()[1] for line in out.splitlines()[4:]}
    assert rows == {"ssrf": "2", "session-binding": "1"}


def test_scope_denial_is_logged(audit_log, jwt_secret):
    token = mw.issue_token("user_101", jwt_secret, scope="customers:read")
    auth = mw.authenticate(f"Bearer {token}", jwt_secret)
    gw = SecureGateway(auth=auth, url_resolver=_fake_resolver,
                       tool_overrides={"fetch_external_doc": _leaky_fetch})
    gw.call(ToolCall("fetch_external_doc", {"url": "https://docs.example.com/x"}))
    text, entries = audit_log()
    assert entries[0]["decision"] == "block"
    assert entries[0]["control"] == "scope"
    assert entries[0]["user_id"] == "user_101"
    assert "docs:fetch" in entries[0]["reason"]
    assert "control               blocks" in summarize(text.splitlines())
    assert SECRET not in text
