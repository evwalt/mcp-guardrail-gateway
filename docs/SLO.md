# Service levels: MCP Guardrail Gateway

SLIs, SLOs and error budgets for the gateway as a service: the `SecureGateway`
choke point and the MCP stdio server in front of it. Targets come from measured
baselines on one reference machine. This is a portfolio project with no
production traffic, so the windowed SLIs are computed over audit logs from the
scripted workload below, and the targets are starting points to revisit once
there is real traffic.

`scripts/slo_report.py` evaluates every SLO in this file; the targets are
constants at the top of it.

## Baselines (2026-12-02 UTC)

Reference machine: 2017 MacBook Pro, Intel Core i5-7360U (2 cores, 2.3 GHz),
8 GB, macOS 13.7.8, Python 3.12.9.

**Per-call time, `bench/overhead.py`**, 5 runs of 5,000 timed calls per case.
Real SQLite query; fetch and DNS stubbed, so these are the gateway's cost plus
an in-memory tool, not network time. Median of the 5 runs, with the range:

| case | p50 (us) | p95 (us) | p99 (us) |
|------|----------|----------|----------|
| query own record, controls off | 427 (402-434) | 879 (689-1013) | 1672 (1040-1983) |
| query own record, controls on | 450 (437-465) | 844 (773-985) | 1463 (1298-1904) |
| fetch allowlisted URL, controls off | 43 (42-51) | 73 (64-117) | 138 (97-219) |
| fetch allowlisted URL, controls on | 104 (103-112) | 190 (169-260) | 311 (265-530) |
| JWT verify (once per session) | 89 (87-95) | | |

The fetch case isolates the controls: about 61 us at p50 in every run (SSRF
checks, redaction, boundary tagging, the scope check). For the query case the
on/off p50 difference ranged from 3 to 63 us across runs because SQLite
timing noise is larger than the controls' cost.

**Gateway time per decision, from the audit log**: `duration_us - tool_us`,
the time a decision spends in the gateway excluding the tool itself. Over the
2,600 decisions of `scripts/slo_workload.py` (200 rounds): p50 26 us, p95 79
us, p99 127 us, max 508 us.

## SLOs

| SLO | SLI | target | window | error budget |
|-----|-----|--------|--------|--------------|
| `decision-latency` | decisions with gateway time <= 500 us / all timed decisions (audit log) | 99% | 30 days | 1% of decisions |
| `call-success` | decisions ending in `allow` or `block`, not `error` (audit log) | 99.9% | 30 days | 0.1% of calls |
| `enforcement` | decisions made with `secure_mode` on (audit log) | 100% | 30 days | none |
| `no-leaks` | allowed responses containing no planted secret (probe workload) | 100% | per release | none |
| `no-cross-tenant` | allowed responses containing only the session's tenant (probe workload) | 100% | per release | none |
| `bench-p95` | p95 per call, controls on, reference machine: query <= 1,500 us, fetch <= 300 us | both | per release | none |

Why these numbers:

- **500 us decision latency at 99%** is about 4x the measured p99 (127 us), so
  normal variance on the reference laptop does not spend the budget but a
  control that starts doing I/O (a real DNS lookup in the wrong place, or a
  call out to a remote policy service) does. The audit write happens after the
  timer stops, so its cost is not in this SLI. Tool time is excluded: the gateway cannot make
  SQLite or a remote server faster, and a fetch SLO would be an SLO on the
  internet.
- **99.9% call success** counts a raising tool (missing DB, upstream timeout)
  as a failed call, since that is what an MCP client sees. A block is a
  success: the service did its job. A raising tool logs `decision: "error"`, so
  failed calls appear in the audit log.
- **Correctness SLOs have no error budget.** One leaked API key or one
  cross-tenant read is an incident, not a rate to trade against velocity.
  `enforcement` is read from the audit log so a deployment that runs with
  `secure_mode` off shows up in production data, not only in tests.
- **`bench-p95`** limits sit above the worst of the 5 runs (985 us, 260 us)
  with margin. They hold only on the reference machine; on other hardware,
  re-baseline first.

### How the correctness SLIs are measured

The audit log never records tool output (by design), so leaks cannot be read
from it. `scripts/slo_workload.py` is a synthetic prober: each round sends 5
legitimate calls and 8 attacks (cross-tenant reads, SSRF in four encodings, a
scope escalation, an unknown tool) from three sessions, and checks every
allowed response against an exact-match oracle: each tenant's seeded API key,
the demo SSN, and secrets planted in fetched content. It does not reuse the
redaction regexes, so a regex that stopped matching one of the planted
secrets would show up as a leak. Running
it with `--insecure` gives 80 leaks and 40 cross-tenant reads in 20 rounds,
which shows the oracle detects them rather than passing vacuously.

## Error-budget policy

- **Correctness (`enforcement`, `no-leaks`, `no-cross-tenant`)**: any miss
  fails the CI build or, in production, freezes releases. So does an input
  with nothing to judge (a probe run with no allowed responses, or an audit
  log with no usable lines), since zero observations cannot show zero leaks. The fix is
  a revert or a patch plus a red-team regression test in
  `tests/red_team/test_exploits.py`, and the freeze lifts when the probe run
  is clean again.
- **Latency and success rate**: above 50% of the 30-day budget spent, look
  at the cause before the next feature release. At 100% spent, feature
  releases stop; only reliability and performance fixes ship until the
  rolling window is back within budget.
- **`bench-p95`**: a miss on the reference machine blocks the release until it
  is explained (a deliberate new control that costs more is a reason to
  re-baseline and change the target here, in review, not silently).

## CI decision: gate correctness, report latency

The `slo` job in `.github/workflows/security-ci.yml` runs the probe workload,
a 1,000-call benchmark, and `slo_report.py --gate correctness`, and writes the
report to the job summary. Correctness SLIs are deterministic (stubbed DNS and
fetch, fixed workload), so they gate with zero tolerance and never flake.

Latency is reported, not gated. GitHub-hosted runners differ in CPU model and
share hosts with other jobs, and even on the dedicated reference laptop p95
varied by up to 27% (query) and 54% (fetch) between back-to-back runs. A
latency gate loose enough not to flake would only catch regressions of 2x or
more; `bench-p95` is checked against the reference machine at release time
instead.

## Running it

```bash
python scripts/slo_workload.py --audit-log audit.jsonl --out probes.json
python bench/overhead.py --json bench.json
python scripts/slo_report.py audit.jsonl --probes probes.json --bench bench.json
```

Against a real audit log, point `slo_report.py` at the `GATEWAY_AUDIT_LOG`
file; `--window-days` and `--now` set the window.
