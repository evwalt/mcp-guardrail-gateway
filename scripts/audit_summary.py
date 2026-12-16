"""Summarize a gateway audit log: decisions overall, blocks by control.

    python scripts/audit_summary.py audit.jsonl [more.jsonl ...]
    python scripts/audit_summary.py < audit.jsonl
"""

from __future__ import annotations

import fileinput
import json
import sys
from collections import Counter


def summarize(lines) -> str:
    decisions: Counter[str] = Counter()
    blocks: Counter[str] = Counter()
    users: dict[str, Counter[str]] = {}
    skipped = 0
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
            decision = entry["decision"]
        except (ValueError, KeyError, TypeError):
            skipped += 1
            continue
        decisions[decision] += 1
        if decision == "block":
            control = entry.get("control") or "(none)"
            blocks[control] += 1
            users.setdefault(control, Counter())[str(entry.get("user_id"))] += 1

    out = [f"decisions: {decisions['allow']} allow, {decisions['block']} block"]
    if decisions["error"]:
        out[0] += f", {decisions['error']} error"
    if skipped:
        out.append(f"skipped {skipped} unparseable line(s)")
    if blocks:
        out.append("")
        out.append(f"{'control':<20}{'blocks':>8}  top users")
        for control, n in blocks.most_common():
            top = ", ".join(f"{u} ({c})" for u, c in users[control].most_common(3))
            out.append(f"{control:<20}{n:>8}  {top}")
    return "\n".join(out)


def main(argv: list[str]) -> int:
    with fileinput.input(argv, encoding="utf-8") as lines:
        print(summarize(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
