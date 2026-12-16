"""SLO report: SLI math, error budgets, windowing, gating, and its inputs."""

from __future__ import annotations

import json
import runpy
from datetime import datetime, timedelta, timezone

import pytest

from scripts import slo_report as sr
from scripts import slo_workload
from src.security import audit

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def entry(decision="allow", *, age=timedelta(hours=1), duration=50.0, tool=None,
          secure=True) -> str:
    return json.dumps({"ts": (NOW - age).isoformat(), "user_id": "user_101",
                       "tool": "query_customer_records", "decision": decision,
                       "control": None, "controls": [], "reason": None,
                       "secure_mode": secure, "duration_us": duration, "tool_us": tool})


def results(lines, window_days=30):
    entries, skipped = sr.load_audit(lines, now=NOW, window=timedelta(days=window_days))
    return {r.slo.key: r for r in sr.audit_results(entries)}, skipped


def test_latency_counts_gateway_time_not_tool_time():
    over = sr.LATENCY_THRESHOLD_US + 1
    res, _ = results([
        entry(duration=5050, tool=5000),         # slow tool, fast gateway: good
        entry(duration=over),                    # slow gateway: bad
        entry(duration=10),
        entry(duration=10),
    ])
    lat = res["decision-latency"]
    assert (lat.good, lat.total) == (3, 4)
    assert lat.sli == 0.75 and lat.met is False


def test_error_budget_consumed_and_remaining():
    # 1,000 decisions at 99%: the budget is 10 slow ones; 4 spend 40% of it.
    lines = [entry() for _ in range(996)]
    lines += [entry(duration=sr.LATENCY_THRESHOLD_US * 2) for _ in range(4)]
    lat = results(lines)[0]["decision-latency"]
    assert lat.met is True
    assert lat.budget_used == pytest.approx(0.4)


def test_errors_spend_call_success_budget():
    lines = [entry() for _ in range(998)] + [entry("error"), entry("error")]
    ok = results(lines)[0]["call-success"]
    assert (ok.good, ok.total) == (998, 1000)
    assert ok.budget_used == pytest.approx(2.0)  # 2 errors against a budget of 1
    assert ok.met is False


def test_zero_budget_slo_is_exhausted_by_one_bad_event():
    res, _ = results([entry() for _ in range(500)] + [entry(secure=False)])
    enf = res["enforcement"]
    assert enf.met is False
    assert enf.budget_used == float("inf")
    assert "exhausted" in sr.render([enf], "")
    assert results([entry()])[0]["enforcement"].budget_used == 0.0


def test_window_and_unparseable_lines():
    lines = [entry(), entry(age=timedelta(days=31)), entry(age=timedelta(hours=-1)),
             "not json", json.dumps({"decision": "allow"}), ""]
    res, skipped = results(lines)
    assert res["call-success"].total == 1  # too old and future entries excluded
    assert skipped == 2


def test_untimed_entries_skip_latency_only():
    lines = [entry(), json.loads(entry()) | {"duration_us": None}]
    res, _ = results([lines[0], json.dumps(lines[1])])
    assert res["decision-latency"].total == 1
    assert res["call-success"].total == 2
    assert "1 untimed" in res["decision-latency"].note


def test_probe_and_bench_results():
    probes = {"calls": 10, "allowed": 8, "leaks": 1, "cross_tenant_reads": 0}
    by = {r.slo.key: r for r in sr.probe_results(probes)}
    assert by["no-leaks"].met is False and by["no-cross-tenant"].met is True

    bench = {"calls": {"query": {"on": {"p95": 900.0}},
                       "fetch": {"on": {"p95": sr.BENCH_P95_LIMITS_US["fetch"] + 1}}},
             "machine": {"cpu": "test cpu"}}
    (r,) = sr.bench_results(bench)
    assert (r.good, r.total, r.met) == (1, 2, False)
    assert "test cpu" in r.note


def test_gates(tmp_path, capsys):
    log = tmp_path / "audit.jsonl"
    log.write_text("\n".join([entry(duration=sr.LATENCY_THRESHOLD_US * 2)] * 10) + "\n")
    probes = tmp_path / "probes.json"
    probes.write_text(json.dumps({"date": "x", "calls": 5, "allowed": 4, "leaks": 0,
                                  "cross_tenant_reads": 0}))
    args = [str(log), "--probes", str(probes), "--now", NOW.isoformat()]

    # Latency misses: fails the default gate, passes the correctness gate.
    assert sr.main(args) == 1
    assert "FAIL (all gate): decision-latency" in capsys.readouterr().out
    assert sr.main(args + ["--gate", "correctness"]) == 0
    out = capsys.readouterr().out
    assert "bench-p95" in out and "no data" in out  # missing input is visible

    probes.write_text(json.dumps({"date": "x", "calls": 5, "allowed": 4, "leaks": 0,
                                  "cross_tenant_reads": 1}))
    assert sr.main(args + ["--gate", "correctness"]) == 1
    assert sr.main(args + ["--gate", "none"]) == 0


def test_correctness_gate_fails_without_evidence(tmp_path, capsys):
    # Regression: a probe run where every call was blocked, or an audit log with no usable rows,
    # used to show "no data" and pass the correctness gate.
    log = tmp_path / "audit.jsonl"
    log.write_text("not json\n")
    probes = tmp_path / "probes.json"
    probes.write_text(json.dumps({"date": "x", "calls": 5, "allowed": 0, "leaks": 0,
                                  "cross_tenant_reads": 0}))
    assert sr.main([str(log), "--probes", str(probes), "--now", NOW.isoformat(),
                    "--gate", "correctness"]) == 1
    out = capsys.readouterr().out
    assert "FAIL (correctness gate): enforcement, no-leaks, no-cross-tenant" in out
    assert "NO EVIDENCE" in out

    # An input that was not given at all is still only reported, not failed.
    assert sr.main(["--probes", str(probes), "--gate", "none"]) == 0
    capsys.readouterr()
    probes.write_text(json.dumps({"date": "x", "calls": 5, "allowed": 4, "leaks": 0,
                                  "cross_tenant_reads": 0}))
    assert sr.main(["--probes", str(probes), "--gate", "correctness"]) == 0


@pytest.fixture
def audit_sink(tmp_path):
    path = tmp_path / "audit.jsonl"
    audit.configure_audit_log(str(path))
    yield path
    audit.close_audit_log()


def test_workload_meets_slos_and_oracle_catches_insecure(audit_sink, tmp_path, capsys):
    secure = slo_workload.run(3)
    calls = len(slo_workload.build_calls()) * 3
    assert secure["calls"] == calls and secure["errors"] == 0
    assert secure["leaks"] == 0 and secure["cross_tenant_reads"] == 0
    assert secure["blocked"] > 0

    # Same workload with the controls off: the oracle must see the leaks.
    insecure = slo_workload.run(1, secure_mode=False)
    assert insecure["leaks"] > 0 and insecure["cross_tenant_reads"] > 0
    assert not any("sk-" in e for e in insecure["examples"])  # no values in the output

    probes = tmp_path / "probes.json"
    probes.write_text(json.dumps(secure))
    assert sr.main([str(audit_sink), "--probes", str(probes), "--gate", "correctness"]) == 1
    out = capsys.readouterr().out
    assert f"audit: {calls + len(slo_workload.build_calls())} decisions" in out
    assert "FAIL (correctness gate): enforcement" in out  # the insecure round is logged


def test_bench_json_feeds_report(tmp_path, capsys):
    out = tmp_path / "bench.json"
    bench = runpy.run_path("bench/overhead.py")
    bench["main"](["--runs", "50", "--json", str(out)])
    data = json.loads(out.read_text())
    assert set(data["calls"]) == {"query", "fetch"}
    assert set(data["calls"]["fetch"]["on"]) == {"p50", "p95", "p99"}
    assert sr.main(["--bench", str(out), "--gate", "correctness"]) == 0
    assert "bench: 50 runs per case" in capsys.readouterr().out
