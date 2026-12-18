"""Verify the gateway's hash-chained audit log.

    python scripts/verify_audit.py audit.jsonl [--head HASH]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.security.audit import verify_chain


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("path", type=Path)
    parser.add_argument("--head", help="trusted audit head")
    opts = parser.parse_args(argv)
    try:
        with opts.path.open("rb") as stream:
            lines = stream.readlines()
        head = verify_chain(lines, opts.head)
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    print(f"ok: {len(lines)} entries, head {head}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
