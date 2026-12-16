"""Report each SLI against its SLO and the error budget used, per docs/SLO.md.

Inputs, each optional (an SLI without its input shows "no data"):

* audit log (JSON lines from ``GATEWAY_AUDIT_LOG``): decision latency, call
  success and enforcement coverage over a rolling window,
* ``--probes``: JSON from ``scripts/slo_workload.py``: leaks and cross-tenant
  reads in allowed responses,
* ``--bench``: JSON from ``bench/overhead.py --json``: per-call p95 against
  the reference-machine baseline.

    python scripts/slo_report.py audit.jsonl --probes probes.json --bench bench.json
    python scripts/slo_report.py --probes probes.json --gate correctness   # CI

Exits 1 when an SLO in the ``--gate`` set is missed (default: all).
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

# Targets and thresholds; docs/SLO.md explains where each number comes from.
LATENCY_THRESHOLD_US = 500.0
BENCH_P95_LIMITS_US = {"query": 1500.0, "fetch": 300.0}


@dataclass(frozen=True)
class SLO:
    key: str
    description: str
    target: float  # fraction of good events; 1.0 means a zero error budget
    source: str  # audit | probes | bench
    correctness: bool = False


SLOS = (
    SLO("decision-latency", f"gateway time <= {LATENCY_THRESHOLD_US:g} us", 0.99, "audit"),
    SLO("call-success", "calls end in allow/block, not error", 0.999, "audit"),
    SLO("enforcement", "decisions made with secure_mode on", 1.0, "audit", correctness=True),
    SLO("no-leaks", "allowed responses with no planted secret", 1.0, "probes",
        correctness=True),
    SLO("no-cross-tenant", "allowed responses with only own tenant", 1.0, "probes",
        correctness=True),
    SLO("bench-p95", "per-call p95, controls on, reference machine", 1.0, "bench"),
)


@dataclass
class Result:
    slo: SLO
    good: int | None = None  # None: no data
    total: int | None = None
    note: str = ""
    # False for an SLI whose input was not given at all. An input that was given but held no
    # usable evidence (an empty audit log, a probe run with nothing allowed) stays True.
    supplied: bool = True

    @property
    def sli(self) -> float | None:
        if not self.total:
            return None
        return self.good / self.total

    @property
    def met(self) -> bool | None:
        return None if self.sli is None else self.sli >= self.slo.target

    @property
    def budget_used(self) -> float | None:
        """Fraction of the error budget spent; inf when a zero budget is broken."""
        if self.sli is None:
            return None
        bad = self.total - self.good
        allowed = (1 - self.slo.target) * self.total
        if allowed <= 0:
            return 0.0 if bad == 0 else float("inf")
        return bad / allowed


def _parse_ts(value: str) -> datetime | None:
    try:
        ts = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def load_audit(lines, *, now: datetime, window: timedelta) -> tuple[list[dict], int]:
    """Entries with a decision inside [now - window, now], plus a skipped count."""
    entries, skipped = [], 0
    start = now - window
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
            ts = _parse_ts(entry["ts"])
            entry["decision"]
        except (ValueError, KeyError, TypeError):
            skipped += 1
            continue
        if ts is None:
            skipped += 1
        elif start <= ts <= now:
            entries.append(entry)
    return entries, skipped


def audit_results(entries: list[dict]) -> list[Result]:
    by_key = {s.key: s for s in SLOS}
    timed = [e for e in entries if isinstance(e.get("duration_us"), (int, float))]
    fast = sum(1 for e in timed
               if e["duration_us"] - (e.get("tool_us") or 0) <= LATENCY_THRESHOLD_US)
    ok = sum(1 for e in entries if e["decision"] in ("allow", "block"))
    secure = sum(1 for e in entries if e.get("secure_mode") is True)
    note = f"{len(entries) - len(timed)} untimed" if len(timed) < len(entries) else ""
    return [
        Result(by_key["decision-latency"], fast, len(timed), note),
        Result(by_key["call-success"], ok, len(entries)),
        Result(by_key["enforcement"], secure, len(entries)),
    ]


def probe_results(probes: dict) -> list[Result]:
    by_key = {s.key: s for s in SLOS}
    allowed = int(probes["allowed"])
    note = "" if probes.get("secure_mode", True) else "probe run had secure_mode off"
    return [
        Result(by_key["no-leaks"], allowed - int(probes["leaks"]), allowed, note),
        Result(by_key["no-cross-tenant"], allowed - int(probes["cross_tenant_reads"]),
               allowed, note),
    ]


def bench_results(bench: dict) -> list[Result]:
    slo = next(s for s in SLOS if s.key == "bench-p95")
    parts, good = [], 0
    for call, limit in BENCH_P95_LIMITS_US.items():
        p95 = float(bench["calls"][call]["on"]["p95"])
        good += p95 <= limit
        parts.append(f"{call} {p95:g}/{limit:g} us")
    cpu = bench.get("machine", {}).get("cpu", "unknown cpu")
    return [Result(slo, good, len(BENCH_P95_LIMITS_US), f"{', '.join(parts)} ({cpu})")]


def _pct(x: float | None, digits: int = 2) -> str:
    if x is None:
        return "-"
    if x == float("inf"):
        return "exhausted"
    return f"{x * 100:.{digits}f}%"


def render(results: list[Result], header: str) -> str:
    out = [header, "",
           f"{'SLO':<18}{'SLI':>9}{'target':>9}{'good/total':>14}{'budget used':>13}"
           f"{'left':>11}  status"]
    for r in results:
        status = {None: "no data", True: "met", False: "MISSED"}[r.met]
        if r.met is None and r.supplied and r.slo.correctness:
            status = "NO EVIDENCE"
        used = r.budget_used
        left = None if used is None else max(0.0, 1 - used)
        counts = "-" if r.total is None else f"{r.good}/{r.total}"
        out.append(f"{r.slo.key:<18}{_pct(r.sli):>9}{_pct(r.slo.target, 1):>9}{counts:>14}"
                   f"{_pct(used, 1):>13}{_pct(left, 1):>11}  {status}"
                   + (f"  ({r.note})" if r.note else ""))
    return "\n".join(out)


def gate_failures(results: list[Result], gate: str) -> list[str]:
    if gate == "none":
        return []
    # A correctness SLO fails on a miss, and also when its input was given but had nothing to
    # judge: zero allowed responses cannot show that nothing leaked.
    return [r.slo.key for r in results
            if (r.met is False and (gate == "all" or r.slo.correctness))
            or (r.met is None and r.supplied and r.slo.correctness)]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("audit_log", nargs="*", help="audit log file(s), JSON lines")
    ap.add_argument("--probes", help="scripts/slo_workload.py --out JSON")
    ap.add_argument("--bench", help="bench/overhead.py --json JSON")
    ap.add_argument("--window-days", type=float, default=30.0)
    ap.add_argument("--now", help="window end, ISO 8601 (default: current time)")
    ap.add_argument("--gate", choices=("all", "correctness", "none"), default="all")
    opts = ap.parse_args(argv)

    now = _parse_ts(opts.now) if opts.now else datetime.now(timezone.utc)
    if now is None:
        ap.error(f"--now is not ISO 8601: {opts.now!r}")
    window = timedelta(days=opts.window_days)
    by_source: dict[str, list[Result]] = {}
    header = f"window: {opts.window_days:g} days ending {now.isoformat(timespec='seconds')}"

    if opts.audit_log:
        lines: list[str] = []
        for path in opts.audit_log:
            with open(path, encoding="utf-8") as fh:
                lines.extend(fh)
        entries, skipped = load_audit(lines, now=now, window=window)
        by_source["audit"] = audit_results(entries)
        header += f"\naudit: {len(entries)} decisions in window"
        if skipped:
            header += f", skipped {skipped} unparseable line(s)"
    if opts.probes:
        with open(opts.probes, encoding="utf-8") as fh:
            probes = json.load(fh)
        by_source["probes"] = probe_results(probes)
        header += (f"\nprobes: {probes['calls']} calls, {probes['allowed']} allowed"
                   f" ({probes['date']})")
    if opts.bench:
        with open(opts.bench, encoding="utf-8") as fh:
            bench = json.load(fh)
        by_source["bench"] = bench_results(bench)
        header += f"\nbench: {bench['runs']} runs per case ({bench['date']})"

    found = {r.slo.key: r for rs in by_source.values() for r in rs}
    # SLIs with no input still appear as "no data", so a missing input is visible.
    results = [found.get(s.key, Result(s, supplied=False)) for s in SLOS]

    print(render(results, header))
    failed = gate_failures(results, opts.gate)
    if failed:
        print(f"\nFAIL ({opts.gate} gate): {', '.join(failed)}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
