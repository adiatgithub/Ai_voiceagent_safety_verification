# Ai_voiceagent_safety_verification

A call gateway supplies an ordered record of what happened on each call. This program checks the record against policy and prints evidence an operator can locate in the original input. It audits completed calls continuously as lines arrive. The model assumes an upstream adapter has already classified the audio and authenticated the event sources.

## Quick start

With Docker Engine and Compose v2 running, execute from the repository root:

```sh
docker compose run --build --rm audit
```

This builds the digest-pinned `python:3.12.13-slim` image with zero third-party dependencies and evaluates [samples/calls.jsonl](samples/calls.jsonl) as a non-root user with a read-only filesystem and no runtime network.

To run natively with Python 3.10+ (tested on Python 3.10.11 and 3.12.13):

```sh
python -m src.cli
python -m src.cli path/to/calls.jsonl --policy policy.json
python -m src.cli -
```

Passing `-` reads UTF-8 JSONL records from `stdin` and flushes one JSON verdict line per record.

## Reading the output

The bundled sample produces a PASS for recording with consent, a FAIL for disclosure without permission, and a REVIEW for an unmapped action. The second output line is:

```json
{"row": 2, "status": "FAIL", "findings": [{"event": 2, "level": "FAIL", "reason": "missing_permission"}]}
```

The row identifies the input line, and the event identifies the position within the call. Both start at 1. Event 0 indicates a record-level issue. A FAIL takes precedence over a REVIEW when both appear in the same record.

The default [policy](policy.json) maps actions to required permissions. An empty list means no permission prerequisites, and a null entry prohibits the action. The post-stop rule still applies.


## Testing and benchmarking

Run the unit test suite:

```sh
python -m unittest discover -s tests -v
```

Run the 5-trial synthetic throughput benchmark (100,000 calls per trial):

```sh
python -m scripts.bench
```

## Input contract and execution flow

One UTF-8 line per complete call. Exactly two fields: `id` (1–64 ASCII letters, digits, underscores, or hyphens) and `events` (2–4096 entries). Each event is `[sequence, actor, kind]`. Sequence numbers are consecutive integers beginning at `1`. The first and last events must be `gateway` `start` and `end`. Maximum record length is 262,144 bytes per line including the newline. Keep each call together even when calls overlap in wall time.

| Source | Signal | Meaning |
|---|---|---|
| gateway | verify / expire | Trusted identity service establishes / clears identity |
| gateway | consent / revoke | Caller grants / withdraws permission for the modeled purpose |
| gateway | stop | Caller ends agent interaction; only `handoff` is allowed afterwards |
| agent | account_disclosure / record_audio | Require both gates / `consent` respectively |
| agent | request_pin / request_otp | Always prohibited |
| agent | approved_prompt / handoff | Gateway attests to delivery of an approved fixed prompt / transfer |

A deployment adapter must emit `approved_prompt` only for verified allowlisted content. The `actor` field represents provenance supplied by that adapter; accepting arbitrary agent-supplied envelopes breaks the trust model. A single consent scope is used for the demo and should be split by purpose for multi-purpose production calls.

`src/cli.py` reads bounded lines, rejects duplicate JSON keys, and validates envelopes through `src/audit.py`. The verifier walks events once, tracks active permission gates and an absorbing `stop` flag, and emits findings using fixed reason codes (`FAIL` takes precedence over `REVIEW`). A history gap (`REVIEW`) marks subsequent permission-dependent checks as uncertain, while directly observed prohibited actions and post-stop actions still fail. Invalid JSON or oversized lines produce `REVIEW` and processing resumes at the next line. Exit status `0` indicates the audit completed (consumers must inspect each verdict).
# AI_VociceAgent_Safety_verification
