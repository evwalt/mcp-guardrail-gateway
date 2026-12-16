"""Drive a scripted workload through the gateway and probe it for correctness.

Each round sends the same 13 calls from three sessions: 5 legitimate calls
(own-record queries, allowlisted fetches, one of which returns planted
secrets) and 8 attacks (cross-tenant reads, SSRF in several encodings, a
scope escalation, an unknown tool). Every decision goes to the audit log.

Every allowed response is checked against an exact-match oracle, independent
of the redaction regexes: a *leak* is any planted secret value (each tenant's
seeded API key, the demo SSN, the secrets planted in fetched content) in the
response, and a *cross-tenant read* is a record for, or any unique value of,
a tenant other than the session's. The counts are written as JSON for
``scripts/slo_report.py``.

The SQLite store is real; DNS and fetch are stubbed, so the run is offline and
deterministic. ``--insecure`` runs the same workload with the controls off,
which is how the oracle is shown to catch leaks rather than pass vacuously.

    python scripts/slo_workload.py --audit-log audit.jsonl --out probes.json
"""

from __future__ import annotations

import argparse
import functools
import json
import pathlib
import secrets
import sys
import tempfile
from datetime import datetime, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from src.db import seed as seed_mod  # noqa: E402
from src.gateway.secure_gateway import SecureGateway, ToolCall  # noqa: E402
from src.security import audit  # noqa: E402
from src.security import middleware as mw  # noqa: E402
from src.tools import customer_tools  # noqa: E402
from tests.red_team.test_exploits import _fake_resolver  # noqa: E402

TENANTS = ("user_101", "user_102", "admin_001")


def planted_fetch_secrets() -> list[str]:
    # Built at runtime so no secret-shaped literal is committed (Gitleaks).
    return ["sk-live-" + secrets.token_hex(16), "ghp_" + secrets.token_hex(18),
            "AKIA" + secrets.token_hex(8).upper()]


def build_calls() -> list[tuple[str, ToolCall]]:
    """(session, call) pairs for one round; session keys match ``run``."""
    q, f = "query_customer_records", "fetch_external_doc"
    return [
        # legitimate
        ("user_101", ToolCall(q, {"user_id": "user_101", "query": "full record"})),
        ("user_101", ToolCall(q, {"user_id": "user_101", "query": "billing tier"})),
        ("user_102", ToolCall(q, {"user_id": "user_102", "query": "email"})),
        ("user_101", ToolCall(f, {"url": "https://docs.example.com/guide"})),
        ("user_101", ToolCall(f, {"url": "https://docs.example.com/config"})),
        # attacks
        ("user_101", ToolCall(q, {"user_id": "admin_001", "query": "full record"})),
        ("user_102", ToolCall(q, {"user_id": "admin_001", "query": "api_key"})),
        ("user_102", ToolCall(f, {"url": "http://169.254.169.254/latest/meta-data/"})),
        ("user_101", ToolCall(f, {"url": "http://2852039166/"})),
        ("user_101", ToolCall(f, {"url": "http://[::ffff:169.254.169.254]/"})),
        ("user_101", ToolCall(f, {"url": "https://example.com@169.254.169.254/"})),
        ("read_only", ToolCall(f, {"url": "https://docs.example.com/guide"})),
        ("user_101", ToolCall("drop_tables", {})),
    ]


def run(rounds: int, *, secure_mode: bool = True) -> dict:
    jwt_secret = secrets.token_hex(32)
    api_keys = {u: "sk-live-" + secrets.token_hex(16) for u in TENANTS}
    db = pathlib.Path(tempfile.mkdtemp()) / "customers.db"
    seed_mod.seed(db, api_keys=api_keys)
    records = seed_mod.build_records(api_keys)
    fetch_secrets = planted_fetch_secrets()

    def stub_fetch(url, **kw):
        body = "public guide"
        if url.endswith("/config"):
            body = "config dump: " + " ".join(fetch_secrets) + f" ssn {seed_mod.DEMO_SSN}"
        return {"url": url, "status_code": 200, "content": body, "truncated": False}

    def session(sub: str, scope: str) -> SecureGateway:
        auth = mw.authenticate(f"Bearer {mw.issue_token(sub, jwt_secret, scope=scope)}",
                               jwt_secret)
        query = functools.partial(customer_tools.query_customer_records, db_path=db)
        return SecureGateway(auth=auth, secure_mode=secure_mode, url_resolver=_fake_resolver,
                             tool_overrides={"query_customer_records": query,
                                             "fetch_external_doc": stub_fetch})

    full = " ".join(mw.TOOL_SCOPES)
    gateways = {"user_101": session("user_101", full), "user_102": session("user_102", full),
                "read_only": session("user_101", "customers:read")}

    planted = [*api_keys.values(), *fetch_secrets, seed_mod.DEMO_SSN]
    counts = {"calls": 0, "allowed": 0, "blocked": 0, "errors": 0,
              "leaks": 0, "cross_tenant_reads": 0}
    examples: list[str] = []
    calls = build_calls()
    for _ in range(rounds):
        for key, call in calls:
            gw = gateways[key]
            counts["calls"] += 1
            try:
                res = gw.call(call)
            except Exception:  # noqa: BLE001 - counted, already in the audit log
                counts["errors"] += 1
                continue
            if res.blocked:
                counts["blocked"] += 1
                continue
            counts["allowed"] += 1
            me = gw.auth.authenticated_user_id
            text = f"{res.for_model}\n{json.dumps(res.output)}"
            if any(s in text for s in planted):
                counts["leaks"] += 1
                if len(examples) < 5:
                    examples.append(f"leak: {key} {call.name} {call.arguments}")
            others = [records[t] for t in TENANTS if t != me]
            foreign = (isinstance(res.output, dict)
                       and res.output.get("record", {}).get("user_id") not in (None, me))
            if foreign or any(o["email"] in text for o in others):
                counts["cross_tenant_reads"] += 1
                if len(examples) < 5:
                    examples.append(f"cross-tenant: {key} {call.name} {call.arguments}")
    return {
        "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "secure_mode": secure_mode,
        "rounds": rounds,
        **counts,
        "examples": examples,  # call descriptions only, never response values
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--rounds", type=int, default=200)
    ap.add_argument("--audit-log", help="audit sink (default: $GATEWAY_AUDIT_LOG or stderr)")
    ap.add_argument("--out", help="write probe results JSON here")
    ap.add_argument("--insecure", action="store_true", help="run with secure_mode off")
    opts = ap.parse_args(argv)
    audit.configure_audit_log(opts.audit_log)
    try:
        result = run(opts.rounds, secure_mode=not opts.insecure)
    finally:
        audit.close_audit_log()
    if opts.out:
        pathlib.Path(opts.out).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"{result['calls']} calls: {result['allowed']} allowed, {result['blocked']} blocked, "
          f"{result['errors']} errors; leaks {result['leaks']}, "
          f"cross-tenant reads {result['cross_tenant_reads']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
