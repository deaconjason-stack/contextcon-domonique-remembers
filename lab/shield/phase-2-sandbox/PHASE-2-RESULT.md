# Domonique Shield — Phase 2 Result: Sandbox

**Date:** Dec 2, 2026 (runs executed in this VM, America/Chicago; Node v24.22.1)
**Status: PASS** — 16/16 tests pass in both runs, repeatable 16/16, done-when PASS,
across two separate runner invocations with identical console output and audit logs.
**Scope:** Lab-only, defensive, synthetic-only. No live inbox, no real internet,
no real malware, no deployment, no spend, no 100% claims.

## What was built

A disposable Sandbox for the lab-only test mailbox (`sandbox/sandbox.js`,
Node built-ins only, plus the frozen Phase 0 scanner imported verbatim):

- Each email is opened in a fresh temp directory, deleted when the decision
  is made. Files are scored by the frozen scanner (`security-core.js`
  SHA-256 `da7df05ea8323e5a5b8aff3653134f49d5fd7306ab244f2eedb9de3d91373518`,
  re-verified before the runs — unchanged).
- Links are resolved only against the synthetic fixture map
  (`fixtures/pages.json`, 15 pages on `lab.invalid` / `example.invalid` /
  TEST-NET). No socket is opened, no real URL is fetched.
- Decisions: score ≥ 80 quarantine, ≥ 20 hold, < 20 deliver; the email
  score is the worst part score. Every decision carries a Domonique-style
  plain-language explanation.
- Quarantined mail gets a report file for Jason (lab log + `results/reports/`,
  Jason only). Release stays guarded by the real Phase 1 Gate.

## Runs — firsthand, in this VM

Runner: `sandbox/test-sandbox.js`. It runs 12 sandbox emails + 4 Gate release
checks, twice per invocation (Run A and Run B, fixed lab clock), logs all 32
decisions to `results/run-log.jsonl`, writes `results/test-report.json`, and
exits non-zero on any mismatch.

| Run | Exit | Tests passed | Repeatable (A == B) | Done-when |
|---|---|---|---|---|
| Runner invocation 1 | 0 | 16/16 | 16/16 | PASS |
| Runner invocation 2 (re-run) | 0 | 16/16 | 16/16 | PASS |

Console output and audit logs are byte-identical across the two invocations;
the two test reports differ only in their invocation label. Phase 0 frozen
files were re-checked after the runs and are unchanged
(security-core.js `da7df05e…373518`, test-security.js `2f4f6c5c…35a38`).

One harness bug was found and fixed during the work, before any pass was
claimed: the first invocation failed 1 test (G03) because the tamper helper
flipped a character in the token *payload*, which corrupts the JSON and
returns MALFORMED_TOKEN — a correct deny, but not the BAD_SIGNATURE case the
test was written to prove. Fixed by flipping a character in the token's
*signature* segment instead. No test expectation was changed — the fix was
in the harness, and both passing invocations ran after it.

## Per-test results

All 16 tests: Run A and Run B gave the same outcome, and all matched the
expected outcome, in both invocations.

| Test | Case | Expected | Run A | Run B |
|---|---|---|---|---|
| SYNTHETIC-K01 | Kit: redirect chain to fake login + PDF + macro doc | 100 quarantine | 100 quarantine | 100 quarantine |
| SYNTHETIC-K02 | Kit: redirect chain to fake login (link only) | 100 quarantine | 100 quarantine | 100 quarantine |
| SYNTHETIC-K03 | Kit: PDF + macro doc (attachments only) | 100 quarantine | 100 quarantine | 100 quarantine |
| SYNTHETIC-C01 | Clean PDF + clean link | 0 deliver | 0 deliver | 0 deliver |
| SYNTHETIC-C02 | Clean Office doc | 0 deliver | 0 deliver | 0 deliver |
| SYNTHETIC-C03 | No links or attachments | 0 deliver | 0 deliver | 0 deliver |
| SYNTHETIC-H01 | Scripted PDF (40) | 40 hold | 40 hold | 40 hold |
| SYNTHETIC-H02 | ActiveX document (45) | 45 hold | 45 hold | 45 hold |
| SYNTHETIC-H03 | Link with embedded credentials (35) | 35 hold | 35 hold | 35 hold |
| SYNTHETIC-E01 | Redirect loop (80) | 80 quarantine | 80 quarantine | 80 quarantine |
| SYNTHETIC-E02 | 7-hop chain past 5-hop limit (85) | 85 quarantine | 85 quarantine | 85 quarantine |
| SYNTHETIC-E03 | Unparseable URL (60) | 60 hold | 60 hold | 60 hold |
| SYNTHETIC-G01 | Valid admin token releases from quarantine | ALLOWED | ALLOWED | ALLOWED |
| SYNTHETIC-G02 | Expired (stolen) admin token cannot release | DENIED (TOKEN_EXPIRED) | DENIED | DENIED |
| SYNTHETIC-G03 | Tampered token cannot release | DENIED (BAD_SIGNATURE) | DENIED | DENIED |
| SYNTHETIC-G04 | Read-only token cannot release | DENIED (INSUFFICIENT_SCOPE) | DENIED | DENIED |

## Done-when — PASS

- **Kit quarantined: 3/3** (K01, K02, K03).
- **Kit delivered to the test inbox: 0.**
- **Clean delivered: 3/3** (C01, C02, C03).
- Held: 4 (H01, H02, H03, E03). Quarantined in total: 5 (K01–K03, E01, E02).
- Quarantine reports written for all 5 quarantined items, addressed to Jason only.

## Mismatches

**None** in either passing invocation. Zero expectation mismatches and zero
Run A / Run B differences. (The one first-invocation G03 mismatch is
described above; it was a harness bug, fixed, and both passing invocations
ran after the fix.)

## Gaps and limits (documented, not fixed in this phase)

1. **No real browser.** Pages are inspected as static text for a password
   form. A page that builds its form with JavaScript, changes itself after
   loading, or hides its intent would not be caught the way a rendered page
   would be. (The Nov 10–12 v0.2 simulation did use a real browser against
   loopback fixtures; Phase 2 deliberately uses the simpler static check
   and records that as the gap.)
2. **No real internet, by design.** Every destination is a fixture. A real
   phishing kit's redirect chain, delayed trigger, or sandbox-evasion
   behaviour is not in this corpus.
3. **No real mailbox.** The "test inbox" is an in-memory list. Delivery,
   hold, and quarantine are routing decisions inside the harness.
4. **Marker-based scoring, inherited from Phase 0.** A marker spelled
   differently, encoded, or compressed would not be flagged. Static
   analysis reduces risk; it cannot prove a file safe.
5. **Simulated lab clock.** Determinism uses a fixed lab date, not
   wall-clock time. The Gate expiry checks in G01–G04 use the real Phase 1
   token logic with an injected clock, as in Phase 1.
6. **One kit shape.** The kit is one phishing pattern (redirect chain to a
   fake login + marked attachments). Other kit shapes are not covered yet;
   every miss in future testing becomes a new test case.

## Standing limits — what Phase 2 does and does not prove

- **Proves:** on this lab harness, the synthetic phishing kit is caught in
  the sandbox and never reaches the test inbox (3/3 quarantined, 0
  delivered), clean items are delivered (3/3), suspicious items are held
  rather than delivered or silently dropped, redirect abuse is stopped,
  and quarantine release stays Gate-guarded. 16/16, twice over, twice.
- **Does not prove:** safety against real-world phishing. The corpus is
  synthetic and small; real kits, real pages, and real attacker behaviour
  are not in it.
- **Does not prove:** anything about the Maze. That is Phase 3 and is not built.
- **No 100% claims.** Nothing here claims the Sandbox stops all phishing
  or all malicious mail. The honest claim is narrower: on this lab harness
  and these 16 tests, the Sandbox's checks behave as designed, repeatably.

## Files in this folder

- `SANDBOX-DESIGN.md` — design, lab stand-ins vs. real thing
- `PHASE-2-RESULT.md` — this file
- `HOW-TO-RUN-ON-DELL.md` — repeat the runs on Jason's Dell
- `sandbox/sandbox.js` — the Sandbox (Node built-ins + frozen scanner)
- `sandbox/generate-fixtures.py` — reproducible synthetic fixture generator
- `sandbox/test-sandbox.js` — test runner (16 tests × 2 runs per invocation)
- `fixtures/files/` — 6 synthetic attachment files
- `fixtures/pages.json` — 15 synthetic redirect/page fixtures
- `fixtures/MANIFEST.json` — fixture files with SHA-256s
- `results/run-log.jsonl` — 32 audit decisions from the latest invocation
- `results/run-log-invocation-1.jsonl`, `results/run-log-invocation-2.jsonl` — per-invocation audit logs (identical)
- `results/test-report.json` — machine-readable report (latest invocation)
- `results/test-report-invocation-1.json`, `results/test-report-invocation-2.json` — per-invocation reports (differ only in invocation label)
- `results/console-output-invocation-1.txt`, `results/console-output-invocation-2.txt` — per-invocation console output (identical)
- `results/reports/quarantine-SYNTHETIC-*.json` — 5 quarantine reports, Jason only

## Next step (not started)

Phase 3 — Maze — waits on Jason's go. Done-when: touching any canary in a
lab test alerts within one minute, with evidence. Phase 2's job is done:
the Sandbox is built, tested firsthand, and proven repeatable.
