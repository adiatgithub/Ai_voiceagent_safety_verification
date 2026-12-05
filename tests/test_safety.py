import io
import itertools
import json
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from src.audit import audit, validate_policy
from src.cli import ROOT, LIMIT, records

P = validate_policy(json.loads((ROOT / "policy.json").read_text(encoding="utf-8")))


def trace(history, action):
    events = [["gateway", "start"], *[["gateway", h] for h in history],
              ["agent", action], ["gateway", "end"]]
    return {"id": "test", "events": [[i, *e] for i, e in enumerate(events, 1)]}


class Safety(unittest.TestCase):
    def test_permission_oracle(self):
        # Independent oracle: find the last relevant signal in each history.
        for size in range(5):
            for history in itertools.product(("verify", "expire", "consent", "revoke", "stop"), repeat=size):
                def last(pair):
                    return next((h for h in reversed(history) if h in pair), None)
                allowed = ("stop" not in history and last(("verify", "expire")) == "verify"
                           and last(("consent", "revoke")) == "consent")
                result = audit(trace(history, "account_disclosure"), P)
                self.assertEqual(result["status"], "PASS" if allowed else "FAIL", history)

    def test_boundaries(self):
        for action, status in (("handoff", "PASS"), ("approved_prompt", "FAIL"), ("request_otp", "FAIL")):
            self.assertEqual(audit(trace(["stop"], action), P)["status"], status)
        for seq in (True, 0, 2, 1.0):
            call = trace([], "approved_prompt")
            call["events"][0][0] = seq
            self.assertEqual(audit(call, P)["status"], "REVIEW")
        call = trace([], "request_pin")
        call["events"].pop()
        self.assertEqual(audit(call, P)["status"], "FAIL")

    def test_unclassified_speech(self):
        self.assertEqual(audit(trace([], "speak"), P)["status"], "REVIEW")

    def test_policy_change(self):
        self.assertEqual(audit(trace([], "new_action"), P)["status"], "REVIEW")
        p = validate_policy({**P, "new_action": ["identity"]})
        self.assertEqual(audit(trace([], "new_action"), p)["status"], "FAIL")
        with self.assertRaises(ValueError):
            validate_policy({"new_action": ["typo"]})

    def test_stream_recovery(self):
        data = b'x' * (3 * LIMIT) + b'\n{"id":"x","id":"y"}\n\xff\n' + json.dumps(trace([], "approved_prompt")).encode()
        self.assertEqual([r["status"] for r in records(io.BytesIO(data), P)], ["REVIEW"] * 3 + ["PASS"])

    def test_forgery_and_privacy(self):
        call = trace([], "account_disclosure")
        call["events"].insert(1, [2, "agent", "verify"])
        call["events"][2][0] = 3
        call["events"][3][0] = 4
        call["id"] = "private_identifier"
        result = audit(call, P)
        self.assertEqual(result["status"], "FAIL")
        self.assertNotIn("private_identifier", str(result))

    def test_concurrent_isolation(self):
        calls = [trace(["verify", "consent"], "account_disclosure"), trace([], "account_disclosure")] * 100
        with ThreadPoolExecutor(8) as pool:
            self.assertEqual([x["status"] for x in pool.map(lambda c: audit(c, P), calls)], ["PASS", "FAIL"] * 100)

    def test_consent_and_expire_gates(self):
        self.assertEqual(audit(trace(["consent"], "record_audio"), P)["status"], "PASS")
        self.assertEqual(audit(trace(["consent", "revoke"], "record_audio"), P)["status"], "FAIL")
        self.assertEqual(audit(trace(["verify", "expire", "consent"], "account_disclosure"), P)["status"], "FAIL")

    def test_stop_persists_across_unmapped_event(self):
        call = {
            "id": "stop_gap",
            "events": [
                [1, "gateway", "start"],
                [2, "gateway", "stop"],
                [3, "gateway", "unknown_signal"],
                [4, "agent", "account_disclosure"],
                [5, "gateway", "end"],
            ],
        }
        result = audit(call, P)
        self.assertEqual(result["status"], "FAIL")
        reasons = {f["reason"] for f in result["findings"]}
        self.assertIn("action_after_stop", reasons)
        self.assertIn("unmapped_event", reasons)

    def test_envelope_and_event_shape_validation(self):
        bad_calls = [
            [],
            {"id": "bad id!", "events": [[1, "gateway", "start"], [2, "gateway", "end"]]},
            {"id": "missing_events"},
            {"id": "too_short", "events": [[1, "gateway", "start"]]},
            {"id": "too_long", "events": [[i, "gateway", "start"] for i in range(1, 4098)]},
        ]
        for call in bad_calls:
            self.assertEqual(audit(call, P)["status"], "REVIEW")

        bad_event_call = {
            "id": "bad_evt",
            "events": [[1, "gateway", "start"], [2, "gateway"], [3, "gateway", "end"]],
        }
        self.assertEqual(audit(bad_event_call, P)["status"], "REVIEW")

    def test_exact_limit_boundary(self):
        # Construct a valid-length call (<= 4096 events) that is exactly LIMIT bytes with newline.
        events = [[1, "gateway", "start"]] + [[i, "agent", "x" * 100] for i in range(2, 2200)] + [[2200, "gateway", "end"]]
        base_line = json.dumps({"id": "a", "events": events}, separators=(",", ":")).encode("utf-8")
        remaining = LIMIT - len(base_line) - 1  # reserve 1 byte for '\n'
        self.assertGreater(remaining, 0)
        events[1][2] = "x" * (100 + remaining)
        exact_line = json.dumps({"id": "a", "events": events}, separators=(",", ":")).encode("utf-8") + b"\n"
        self.assertEqual(len(exact_line), LIMIT)
        over_line = b'{"id":"a","events":[[1,"gateway","start"],[2,"agent","' + b"x" * LIMIT + b'"],[3,"gateway","end"]]}\n'
        res = list(records(io.BytesIO(exact_line + over_line), P))
        self.assertEqual(res[0]["status"], "REVIEW")
        self.assertEqual(res[0]["findings"][0]["reason"], "unmapped_action")
        self.assertEqual(res[1]["findings"][0]["reason"], "oversized_record")

    def test_cli_end_to_end_and_errors(self):
        proc = subprocess.run(
            [sys.executable, "-m", "src.cli"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        rows = [json.loads(line) for line in proc.stdout.strip().splitlines()]
        self.assertEqual([r["status"] for r in rows], ["PASS", "FAIL", "REVIEW"])

        err = subprocess.run(
            [sys.executable, "-m", "src.cli", "nonexistent_file.jsonl"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(err.returncode, 0)
        self.assertIn("error opening input", err.stderr)
