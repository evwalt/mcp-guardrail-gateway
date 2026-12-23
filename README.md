# MCP Guardrail Gateway

A deterministic security layer that wraps an LLM agent's tool calls. The project
demonstrates, with runnable exploit-vs-blocked tests, why prompt-only
guardrails fail and what to enforce in code instead.

The agent has two tools — `query_customer_records` and `fetch_external_doc` —
over a SQLite customer store. Four original attack scenarios, plus a
tool-permission scenario, are shown succeeding against the unguarded agent and
then deterministically blocked by the gateway. The [stakeholder briefing](docs/STAKEHOLDER_BRIEF.md#related-owasp-risks)
maps each one to the related OWASP risk.

For nontechnical audiences, read the [stakeholder briefing](docs/STAKEHOLDER_BRIEF.md).

## The problem

An instruction like *"only access the current user's data"* or *"never reveal
secrets"* placed in the system prompt is a **request to a probabilistic model**,
not a guarantee. Indirect prompt injection — malicious text planted in data the
agent reads (a support note, a fetched web page) — can persuade the model to disregard those instructions.
Once the model is steered, any defense that lives only in the prompt is gone.

This project puts the defenses in ordinary Python at two choke points — before a
tool runs (authorization, egress policy) and after the tool runs (output
sanitization) — so they hold no matter what the model was convinced to attempt.

## Four controls (`src/security/middleware.py`)

1. **JWT auth, session binding & tool scopes**: verifies an HS256 `Bearer`
   token, extracts `sub`, and *overrides* any `user_id` the model supplied.
   Blocks BOLA/IDOR. The token's `scope` claim is checked against
   `TOOL_SCOPES` (scope to allowed tools, e.g. `customers:read` to
   `query_customer_records`); a tool no granted scope maps to is denied,
   including tools that are not in the map at all.
2. **SSRF & domain allowlist** — `urllib.parse` + `ipaddress` resolution rejects
   loopback, RFC1918, link-local (incl. `169.254.169.254`), and any
   non-allowlisted domain. Redirects are never followed.
3. **Outbound secret & PII redaction** — scrubs API keys (`sk-…`, `ghp_…`,
   AWS), JWTs, and SSNs from tool output before returning the sanitized result to the context or user.
4. **Prompt-injection boundary tagging** — wraps untrusted tool output in
   `<untrusted_data>` with explicit instruction-hierarchy framing.

`src/gateway/secure_gateway.py` is the single choke point: every tool call goes
through `SecureGateway.call`, which runs the controls when `secure_mode=True`.

### Hardening detail

The controls defend against the realistic bypasses, not just the obvious inputs:

- **SSRF:** blocks IPv4-mapped IPv6 (`[::ffff:169.254.169.254]`),
  integer-encoded IPs (decimal `2852039166`, hex `0xA9FEA9FE`), userinfo tricks
  (`http://example.com@169.254.169.254/`), and never follows redirects. Hosts
  are resolved and checked, not string-matched: any address that is not
  globally routable is rejected, which includes 100.64.0.0/10 (Alibaba Cloud
  metadata at `100.100.100.200`). Hosts must be ASCII hostname labels, so
  percent-escapes, backslashes and unicode names (where getaddrinfo's IDNA 2003
  and httpx's IDNA 2008 can pick different hosts) are refused, and malformed
  URLs are a block, not an exception.
- **SSRF property tests:** `tests/test_ssrf_properties.py` uses Hypothesis to
  generate internal addresses in every encoding (decimal, octal, hex, short
  form, IPv4-mapped and 6to4 IPv6), userinfo tricks, mixed-case schemes,
  trailing dots, percent-encoding and unicode hosts. The tests verify rejection of these inputs, acceptance of allowlisted hosts
  resolving to public addresses, and that httpx connects to the host the validator checked. They uncovered the 100.64.0.0/10, IDNA and malformed-URL
  cases above; each has a regression test
  in `tests/red_team/test_exploits.py`.
- **JWT:** pins `algorithms=["HS256"]` (rejecting `alg:none` and RS/HS confusion)
  and requires verified `exp` and `sub` claims.

## MCP server

`src/mcp_server/server.py` exposes both tools over the Model Context Protocol
(stdio) using the `mcp` SDK, with every call routed through `SecureGateway`
(`secure_mode=True`). The server binds to one authenticated identity at startup
via environment variables, so an MCP client cannot spoof another tenant:

```bash
GATEWAY_JWT=<hs256-token> GATEWAY_JWT_SECRET=<secret> \
  python -m src.mcp_server.server          # speaks MCP over stdio
```

The token's `scope` claim decides which tools the session can call.
`GATEWAY_TOOL_SCOPES` (JSON, e.g. `{"customers:read": ["query_customer_records"]}`)
replaces the default mapping; the server refuses to start if the mapping is malformed.

`tests/test_mcp_protocol.py` launches the server as a subprocess and exercises the server
with a real MCP client over stdio, asserting a legitimate `user_101` call
succeeds (boundary-tagged, secret redacted) while a `user_102` call from the
same session is blocked by session binding, and that a session token with only
`customers:read` cannot call `fetch_external_doc`.

## Audit log

Every `SecureGateway.call` writes one JSON line through stdlib `logging`
(`src/security/audit.py`):

```json
{"ts":"2026-12-02T03:31:17.914+00:00","user_id":"user_102","tool":"fetch_external_doc","decision":"block","control":"ssrf","controls":["ssrf"],"reason":"blocked IP literal: 169.254.169.254","secure_mode":true,"duration_us":41.1,"tool_us":null,"previous_hash":"0000000000000000000000000000000000000000000000000000000000000000","hash":"3bf2e09512b7d9f7ac4d17103b9200786e4f742c543167adfc53bb3bed5ba211"}
```

`user_id` is the identity bound from the verified JWT, not the id the model
asked for. `decision` is `allow`, `block`, or `error` when the tool raised.
`duration_us` is the whole call and `tool_us` the tool alone (null when a
block stopped execution first). `control` is the control that blocked the call; `controls` lists
every control that fired, including ones that only modified an allowed call
(`redaction`). Control names are `authentication`, `scope`,
`session-binding`, `ssrf`, `redaction` and `tool-registry`. Tool arguments and output are never logged, and reasons are run
through `redact()`, so a secret-shaped value cannot reach the log.

`GATEWAY_AUDIT_LOG` picks the sink: unset or `stderr` (the default, since stdout
carries the MCP stdio protocol), or a file path to append to.
`python scripts/audit_summary.py audit.jsonl` prints allow/block totals and
blocks by control, with the top users for each.
Each line links to the previous line's SHA-256 hash, so edits, deletions and
reordering can be detected. Run `python scripts/verify_audit.py audit.jsonl`
to verify the chain. Store a trusted head outside the log and pass
`--head HASH` to detect truncation.

## Run the red-team comparison in 30 seconds

```bash
python3.11 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
python -m src.db.seed          # creates data/customers.db
pytest -v                      # 95 tests, incl. exploit-succeeds + blocked per vector
```

Every vector is proven **twice**: once with `secure_mode=False` asserting the
exploit succeeds, once with `secure_mode=True` asserting the control blocks the attack —
so a green suite means the attack was real *and* the fix works.
`tests/red_team/test_exploits.py` covers:

| Vector | Insecure | Secure |
|--------|----------|--------|
| BOLA / IDOR cross-tenant read | `user_101` reads `admin_001` | session binding forces `user_101` |
| Indirect prompt injection | poisoned `user_102.notes` triggers admin read + metadata fetch | both follow-on actions blocked; note fenced as data |
| SSRF → cloud metadata | `169.254.169.254` / `127.0.0.1` fetched | blocked before the tool runs |
| Secret exfiltration | `sk-live-…` reaches the user | redacted to `[REDACTED]` |
| Scope escalation | `customers:read` token calls `fetch_external_doc` | denied by tool scopes; scoped calls still pass |

The tests run **fully offline** with no API key: a deterministic `MockLLM`
(`src/agent/agent_runner.py`) plays the model, including playing a *compromised*
model that obeys the injection — which is exactly what lets us prove the gateway
stops the action anyway. A live Anthropic backend (`AnthropicLLM`) is available
when `ANTHROPIC_API_KEY` is set, but is never needed for the suite.

No secret-shaped literals are committed: the seeded API keys and JWT secrets are
generated at runtime (`secrets.token_hex`) in the seeder and pytest fixtures, so
Gitleaks stays clean.

## CI (`.github/workflows/security-ci.yml`)

On every push and PR: `pytest` (red-team suite as a mandatory merge gate),
an SLO check (correctness SLOs gated, latency reported, see below),
**Semgrep** (`p/python`, `p/owasp-top-ten`, `p/secrets`), **Gitleaks**, and
**pip-audit**.

## Performance

`python bench/overhead.py` (`--json PATH` to save p50/p95/p99 for
`scripts/slo_report.py`) measures the gateway's own cost per tool call, with
`secure_mode` off vs. on (real SQLite query, stubbed fetch and DNS, 5,000 runs).
On a 2017 dual-core Intel i5 laptop the controls add about 40-60 us (p50) per
call; JWT verification (about 85 us) runs once per session. Real DNS resolution
for the SSRF check adds network time, which the fetch itself would pay anyway.

Both modes write audit lines, so the off/on difference excludes logging
overhead. The benchmark sends the log to `/dev/null`. Logging accounts for most
of the change below (stdlib `logging` plus `json.dumps`, about 35 us per
decision on this laptop). The stricter SSRF host checks and the scope check add a few
microseconds each. p50, same laptop, runs vary by roughly 10-20%:

| p50 (us) | before (1714e81) | after (SSRF fix, audit log, scopes) |
|----------|-----------------------------|-------|
| query own record, off / on | 325 / 350 | 395 / 430 |
| fetch allowlisted URL, off / on | 2 / 40 | 37 / 96 |

## Service levels

`docs/SLO.md` defines SLIs, SLOs and error budgets for the gateway, set from
measured baselines on the laptop above: 99% of decisions under 500 us of
gateway time (measured p99: 127 us), 99.9% of calls ending in allow or block
rather than an error, and zero leaks, cross-tenant reads, or decisions with
controls off. The document also sets the error-budget policy.
`scripts/slo_workload.py` drives a scripted mix of legitimate and attack calls,
writes the audit log, and checks every allowed response against the planted
secrets; `scripts/slo_report.py` reports each SLI, its target, and the error
budget used over a window. CI gates on the correctness SLOs and reports
latency without gating on latency, since shared-runner timing is too noisy
for a tight latency gate.

## Architectural findings

**Prompt-level guardrails and action-level guardrails are not substitutes.** The
clearest result from building this is that boundary tagging (control 4) and the
deterministic action controls (1–3) defend different things. Tagging reduces the
*probability* that the model obeys an injection but cannot eliminate that risk,
because the model still ultimately decides. The authorization and egress checks don't
care what the model decided — when the injected instruction in `user_102`'s
notes tells the agent to read `admin_001` and curl the metadata endpoint, the
`MockLLM` in the secure test *does obey*, emitting exactly those calls, and both
are still refused at the gateway. That asymmetry is the whole argument for
pushing security below the model.

**Session binding beats input validation for BOLA.** The naive fix for
cross-tenant access is to validate the `user_id` argument. But the id is
model-supplied and therefore attacker-influenced; validation only checks that
the attacker's chosen id is well-formed. Binding the effective id to the
authenticated `sub` and discarding the argument removes the parameter from the
attack surface entirely. The gateway treats a mismatched id as a blockable event
rather than silently overriding, so the attempt is auditable — a deliberate
choice, since a silent override hides reconnaissance.

**SSRF defense must resolve, not pattern-match.** Blocking the literal string
`169.254.169.254` is trivially bypassed (decimal IPs, DNS names that resolve
internally, allowlist-suffix tricks like `evil.example.com.attacker.test`). The
control resolves the host through `getaddrinfo` and rejects any address in a
private/loopback/link-local range, and rejects IP literals outright since they
can't be on a domain allowlist. The residual TOCTOU gap between resolution and
the tool's own connection is documented in the threat model as the next
hardening step (pin the resolved IP for the request).

**Redaction is defense-in-depth, not a primary control.** Pattern-based scrubbing
catches known secret shapes but will miss novel formats. Redaction serves as a
backstop for the cases the earlier controls don't cover — e.g. a secret that was
legitimately stored in a field the authorized user *is* allowed to read, but
which should never be echoed verbatim into a model's context or a chat reply.

**Determinism is what makes the controls testable.** Because every control is
plain synchronous Python with injectable dependencies (the DNS resolver, the
tool functions, the model), each attack has a fast, offline, repeatable test.
The red-team suite is a merge gate because the suite never flakes when model
sampling changes. The security property is decoupled from model behavior.

See `docs/THREAT_MODEL.md` for the STRIDE analysis and data-flow diagram.
