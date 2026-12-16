"""Measure the gateway's own per-call overhead (secure_mode on vs. off).

Tools are real (SQLite query) or stubbed (fetch), and DNS is stubbed, so this
isolates the cost of the security controls, not network latency. The audit
log goes to /dev/null unless GATEWAY_AUDIT_LOG is set, so its JSON formatting
is measured but terminal or disk I/O is not.

    python bench/overhead.py                       # table
    python bench/overhead.py --json bench.json     # also write results for scripts/slo_report.py
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import platform
import secrets
import statistics
import sys
import tempfile
import time
from datetime import datetime, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
os.environ.setdefault("GATEWAY_AUDIT_LOG", os.devnull)

from src.db import seed as seed_mod  # noqa: E402
from src.gateway.secure_gateway import SecureGateway, ToolCall  # noqa: E402
from src.security import middleware as mw  # noqa: E402
from tests.red_team.test_exploits import _fake_resolver, make_gateway  # noqa: E402

N = 5000


def measure(fn, n: int = N) -> dict[str, float]:
    """Return p50/p95/p99 in microseconds over ``n`` timed calls."""
    for _ in range(200):
        fn()
    xs = []
    for _ in range(n):
        t = time.perf_counter_ns()
        fn()
        xs.append(time.perf_counter_ns() - t)
    xs.sort()
    return {"p50": round(statistics.median(xs) / 1000, 1),
            "p95": round(xs[int(n * 0.95)] / 1000, 1),
            "p99": round(xs[int(n * 0.99)] / 1000, 1)}


def _cpu() -> str:
    if sys.platform == "darwin":
        try:
            import subprocess
            return subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"],
                                  capture_output=True, text=True, check=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            pass
    try:
        for line in pathlib.Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def stub_fetch(url, **kw):
    return {"url": url, "status_code": 200, "content": "public doc", "truncated": False}


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--runs", type=int, default=N, help=f"timed calls per case (default {N})")
    ap.add_argument("--json", metavar="PATH", help="also write results as JSON")
    opts = ap.parse_args(argv)
    n = opts.runs

    secret = secrets.token_hex(32)
    token = mw.issue_token("user_101", secret, scope=" ".join(mw.TOOL_SCOPES))
    db = pathlib.Path(tempfile.mkdtemp()) / "customers.db"
    ids = ("user_101", "user_102", "admin_001")
    seed_mod.seed(db, api_keys={u: "sk-live-" + secrets.token_hex(16) for u in ids})
    auth = mw.authenticate(f"Bearer {token}", secret)

    query = ToolCall("query_customer_records", {"user_id": "user_101", "query": "full record"})
    fetch = ToolCall("fetch_external_doc", {"url": "https://docs.example.com/guide"})

    rows = {}
    for secure in (False, True):
        gq = make_gateway(auth, secure_mode=secure, db_path=db)
        gf = SecureGateway(auth=auth, secure_mode=secure, url_resolver=_fake_resolver,
                           tool_overrides={"fetch_external_doc": stub_fetch})
        rows[secure] = (measure(lambda: gq.call(query), n), measure(lambda: gf.call(fetch), n))
    jwt = measure(lambda: mw.authenticate(f"Bearer {token}", secret), n)

    print(f"{'call':<28}{'off p50/p95/p99 (us)':>24}{'on p50/p95/p99 (us)':>24}"
          f"{'overhead p50':>16}")
    calls = {}
    for i, (key, name) in enumerate((("query", "query own record (SQLite)"),
                                     ("fetch", "fetch allowlisted URL"))):
        off, on = rows[False][i], rows[True][i]
        calls[key] = {"off": off, "on": on}
        cells = [f"{m['p50']:.1f}/{m['p95']:.1f}/{m['p99']:.1f}" for m in (off, on)]
        print(f"{name:<28}{cells[0]:>24}{cells[1]:>24}{on['p50'] - off['p50']:>13.1f} us")
    print(f"JWT verify, once per session: p50 {jwt['p50']:.1f} us")

    if opts.json:
        result = {
            "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "machine": {"cpu": _cpu(), "os": platform.platform(),
                        "python": platform.python_version()},
            "runs": n,
            "calls": calls,
            "jwt_verify": jwt,
        }
        pathlib.Path(opts.json).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
