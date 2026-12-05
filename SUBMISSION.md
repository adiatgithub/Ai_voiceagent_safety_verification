Submission Header: 4. AI Voice Agent Safety & Invariant Verification  
Candidate Name: Aditi Sahu
Institution & Roll Identifier: Vellore Institute of Technology | 23BAI11371  
GitHub Repository Link: [Ai_voiceagent_safety_verification](https://github.com/adiatgithub/Ai_voiceagent_safety_verification#ai_vociceagent_safety_verification)

## 1. Problem Definition

Continuously audit 100,000 completed calls per day for policy breaches. Definitive findings require trustworthy observations. The submission models action and authorization telemetry provided by a gateway. Its guarantees apply to this event contract. Audio interpretation and gateway authentication are upstream responsibilities.

## 2. Solution Approach with usecase

1. Supply one ordered call envelope per line.
2. Load a policy defining prerequisites and prohibited actions.
3. Evaluate the call and inspect each finding by row and event number.
4. Escalate violations and route uncertain records to review.

For example, recording after consent passes until the caller revokes it. Later consent cannot erase an earlier breach. Deterministic temporal checks support replay and explanation. The approach depends on accurate classification upstream.

## 3. User Interface Design

A terminal accepts files or a continuous standard-input stream and emits one machine-readable JSON verdict per envelope. Fixed reason codes avoid copying sensitive input into findings.

## 4. System Architecture & Technical Approach

For each position t, maintain the set of active permissions before t and an absorbing stop flag. An action requires its configured permission set to be a subset of current permissions. Null policy entries prohibit an action outright. A dictionary indexes actions and a set tracks active gates. With bounded action names and two gates, processing is linear in input bytes. Memory is bounded by one record and its findings per worker.

## 5. Invariants, Concurrency & Edge Conditions

Each call starts with empty permissions. Later evidence cannot clear stored breaches. Broken order or unknown events prevent a clean verdict. Only a gateway signal can grant permission. Tests compare all 781 histories up to four control signals against a last-signal oracle. Other tests cover malformed input, exact byte-limit and oversized records, stream recovery, policy changes, forged grants, unclassified speech, prohibited actions, persistent `stop` across unmapped events, CLI error handling, and isolated concurrent evaluations.

## 6. Empirical Benchmarks & Performance Metrics

Linux x86-64 (`python:3.12.13-slim` container), CPython 3.12.13, one process and one benchmark thread (`python -m scripts.bench`). Five sequential trials each parse 100,000 in-memory JSON lines rotating three synthetic 3–4-event examples from `samples/calls.jsonl`. The harness verifies verdict counts across trials. Median throughput was 130,091 calls/s (range 114,209–132,453). This measures decoding and verification, excluding output serialization, disk, audio inference and network. Daily mean demand is 1.16 calls/s. Synthetic throughput cannot establish production latency or real-speech accuracy.

## 7. Trade-Off Analysis & Scalability Limits

Independent complete calls eliminate shared mutable permission state. Completion introduces end-of-call detection latency. At one million calls/day, mean demand is 11.57 calls/s. At higher burst rates the single reader and synchronous output serialize progress. Partition by call ID, persist offsets with verdicts, and apply queue backpressure. Long calls increase buffered evidence and finding counts. Operational capacity requires measured arrival bursts, realistic call lengths and sink timings.
