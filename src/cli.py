import argparse
import json
import sys
from pathlib import Path

from .audit import audit, validate_policy

LIMIT = 256 * 1024
ROOT = Path(__file__).resolve().parents[1]


def unique(pairs):
    """Reject JSON objects with duplicate keys."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate field")
    return result


def records(stream, policy):
    """Yield bounded, parsed, and audited verdict dicts from a binary JSONL stream."""
    while line := stream.readline(LIMIT + 1):
        if len(line) > LIMIT:
            while line and not line.endswith(b"\n"):
                line = stream.readline(LIMIT + 1)
            reason = "oversized_record"
        else:
            try:
                call = json.loads(line.decode("utf-8"), object_pairs_hook=unique)
                yield audit(call, policy)
                continue
            except (ValueError, RecursionError):
                reason = "invalid_json"
        yield {"status": "REVIEW", "findings": [{"event": 0, "level": "REVIEW", "reason": reason}]}


def main():
    """CLI entry point for auditing a JSONL file or stdin against a policy file."""
    parser = argparse.ArgumentParser(description="Audit voice agent call logs against policy.")
    parser.add_argument("input", nargs="?", help="JSONL file path or - for stdin")
    parser.add_argument("--policy", type=Path, default=ROOT / "policy.json", help="Path to policy JSON")
    args = parser.parse_args()
    try:
        policy = validate_policy(
            json.loads(args.policy.read_text(encoding="utf-8"), object_pairs_hook=unique)
        )
    except (OSError, ValueError) as exc:
        print(f"error loading policy {args.policy}: {exc}", file=sys.stderr)
        raise SystemExit(1)
    try:
        source = sys.stdin.buffer if args.input == "-" else open(args.input or ROOT / "samples/calls.jsonl", "rb")
    except OSError as exc:
        print(f"error opening input {args.input}: {exc}", file=sys.stderr)
        raise SystemExit(1)
    with source:
        for row, result in enumerate(records(source, policy), 1):
            print(json.dumps({"row": row, **result}), flush=True)


if __name__ == "__main__":
    main()
