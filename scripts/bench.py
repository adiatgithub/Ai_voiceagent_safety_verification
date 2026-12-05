"""Five independent timed passes over serialized synthetic traffic."""
import io
import json
import time
from statistics import median

from src.audit import validate_policy
from src.cli import ROOT, records


def main():
    """Run five 100,000-call benchmark trials and print per-trial throughput."""
    policy = validate_policy(json.loads((ROOT / "policy.json").read_text(encoding="utf-8")))
    rows = (ROOT / "samples/calls.jsonl").read_bytes().splitlines(keepends=True)
    if not rows:
        raise ValueError("samples/calls.jsonl must contain at least one record")
    data = b"".join(rows[i % len(rows)] for i in range(100_000))
    expected = None
    rates = []
    for _ in range(5):
        start = time.perf_counter()
        counts = {"PASS": 0, "REVIEW": 0, "FAIL": 0}
        for result in records(io.BytesIO(data), policy):
            counts[result["status"]] += 1
        if expected is None:
            expected = counts
        else:
            assert counts == expected
        rates.append(round(100_000 / (time.perf_counter() - start)))
    print("Calls/second per trial", rates, "Median", median(rates))


if __name__ == "__main__":
    main()
