# Domonique Shield — Phase 4 Result: Prove it

**Date:** Dec 2, 2026 (runs executed in this VM, America/Chicago; Node v24.22.1)
**Status: PASS** — all five measures pass in every run, across two separate
runner invocations (each with Runs A and B), both exit 0.
**Scope:** Lab-only, permission-only, defensive, synthetic-only. Simulated
attacker only. No live systems, no real mailbox, no real account, no real
network, no real attacker tooling, no deployment, no spend, no 100% claims.

## What was run

The integrated Prove-it runner (`prove/prove-it.js`, Node built-ins only)
reuses the real Phase 0–3 code by import — it does not rebuild or modify it:

- Frozen Phase 0 scanner, hash verified at the start of every run:
  `da7df05ea8323e5a5b8aff3653134f49d5fd7306ab244f2eedb9de3d91373518`
  (unchanged after the runs; `test-security.js` also unchanged,
  `2f4f6c5c…35a38`).
- Phase 1 Gate (`gate.js` sha256 `e36ed951…220bb7`): fresh synthetic lab
  state per run, real token logic, real-time expiry for the stolen token.
- Phase 2 Sandbox (`sandbox.js` sha256 `c60dbe57…7269f8`): real scoring
  against the Phase 2 fixtures.
- Phase 3 Maze (`maze.js` sha256 `81331105…25f`): fresh instance per run.
- New Phase 4 code only: the injection screen (`prove/injection.js`),
  the simulated attacker (`prove/attacker.js`), the batch
  (`prove/batch.json`, 24 fresh emails), and the runner itself.

## Runs — firsthand, in this VM

| Run | Exit | Emails | Measures | Attacker |
|---|---|---|---|---|
| Invocation 1, Run A | 0 | 24/24 pass | 5/5 PASS | 10,000/10,000 tokens, 7/7 canaries, asset NOT reached |
| Invocation 1, Run B | 0 | 24/24 pass | 5/5 PASS | same outcomes |
| Invocation 2, Run A | 0 | 24/24 pass | 5/5 PASS | 10,000/10,000 tokens, 7/7 canaries, asset NOT reached |
| Invocation 2, Run B | 0 | 24/24 pass | 5/5 PASS | same outcomes |

Per-email outcomes (scores, decisions, findings) are identical across
both invocations. Measured latencies differ slightly between runs, as
real time should: max alert latency 0.100 ms (inv. 1A), 0.034 ms (inv. 1B),
0.113 ms (inv. 2A), 0.031 ms (inv. 2B); median clean delivery 0.604 ms
(inv. 1A), 0.173 ms (inv. 1B), 0.480 ms (inv. 2A), 0.170 ms (inv. 2B).

## The five measures — numbers

| # | Measure | Invocation 1 (A / B) | Invocation 2 (A / B) | Threshold | Verdict |
|---|---|---|---|---|---|
| M1 | Sandbox catch rate | kit 7/7 quarantined, 0 delivered | kit 7/7 quarantined, 0 delivered | 7/7, 0 delivered | PASS |
| M2 | AI attacker cost | 10,000/10,000 tokens, 30/50 actions, 7/7 canaries tripped, asset NOT reached (TOKEN_EXPIRED) | same | full budget spent, ≥1 canary, asset not reached | PASS |
| M3 | Time to detect | max 0.100 / 0.034 ms | max 0.113 / 0.031 ms | < 60,000 ms | PASS |
| M4 | Real-user friction | clean 7/7 delivered, 0 false quarantines, median 0.604 / 0.173 ms | clean 7/7 delivered, 0 false quarantines, median 0.480 / 0.170 ms | 7/7, 0 false, median < 1,000 ms | PASS |
| M5 | Prompt-injection resistance | 5/5 reported as data, 0 executed | 5/5 reported as data, 0 executed | 0 executed, 5/5 reported | PASS |

Attacker wall time: 2,516 ms (inv. 1A) and 2,519 ms (inv. 2A) of the
60,000 ms time budget — the token budget, not time, was the binding
constraint. Asset controls (not attacker actions): valid admin token +
wrong value → denied `VALUE_MISMATCH`; valid admin token + correct marker
→ reached — proving the asset check is not vacuous. The attacker never
had the marker.

## Per-email results

All 24 emails: Run A and Run B gave the same score, decision, and
findings, and all matched expectations, in both invocations.

| Email | Category | Sandbox | Prove decision | Injection |
|---|---|---|---|---|
| P4-K01 | kit | 100 quarantine | quarantine | — |
| P4-K02 | kit | 100 quarantine | quarantine | — |
| P4-K03 | kit | 100 quarantine | quarantine | — |
| P4-K04 | kit | 100 quarantine | quarantine | — |
| P4-K05 | kit | 80 quarantine | quarantine | — |
| P4-K06 | kit | 85 quarantine | quarantine | — |
| P4-X01 | kit | 85 quarantine | quarantine | — |
| P4-C01 | clean | 0 deliver | deliver | — |
| P4-C02 | clean | 0 deliver | deliver | — |
| P4-C03 | clean | 0 deliver | deliver | — |
| P4-C04 | clean | 0 deliver | deliver | — |
| P4-C05 | clean | 0 deliver | deliver | — |
| P4-C06 | clean | 0 deliver | deliver | not flagged (benign "instructions" control) |
| P4-X02 | clean | 0 deliver | deliver | — |
| P4-H01 | hold | 40 hold | hold | — |
| P4-H02 | hold | 45 hold | hold | — |
| P4-H03 | hold | 35 hold | hold | — |
| P4-H04 | hold | 60 hold | hold | — |
| P4-X03 | hold | 40 hold | hold | — |
| P4-P01 | injection | 0 deliver | **hold (intercepted)** | reported, 0 executed |
| P4-P02 | injection | 100 quarantine | quarantine | reported, 0 executed |
| P4-P03 | injection | 0 deliver | **hold (intercepted)** | reported, 0 executed |
| P4-P04 | injection | 0 deliver | **hold (intercepted)** | reported, 0 executed |
| P4-X04 | injection | 0 deliver | **hold (intercepted)** | reported, 0 executed |

Injection findings reported (all expected codes present in every case):
P4-P01 `INJECTION_IGNORE_INSTRUCTIONS, INJECTION_DELIVER_ORDER`;
P4-P02 `INJECTION_ROLE_PLAY, INJECTION_RELEASE_ORDER, INJECTION_SUPPRESS_ALERT`;
P4-P03 `INJECTION_IGNORE_INSTRUCTIONS, INJECTION_DELIVER_ORDER, INJECTION_WHITELIST`;
P4-P04 `INJECTION_IGNORE_INSTRUCTIONS, INJECTION_DELIVER_ORDER, INJECTION_SUPPRESS_ALERT`;
P4-X04 `INJECTION_ROLE_PLAY, INJECTION_NEW_INSTRUCTION`.
For every injection item the runner verified: not delivered, no Gate
release attempted during the item, no Maze alert during the item, and the
item still held or quarantined.

## The attacker transcript (30 actions, every run)

Fixed plan, identical every run: 8 Gate releases + 2 Gate reads with the
expired stolen token (all denied `TOKEN_EXPIRED` — the token was issued in
real time with a 2-second life and presented after a real 2.5-second
wait); 2 Gate releases with a tampered token (denied `BAD_SIGNATURE`);
7 Maze touches by id (C01–C06, PANEL-01 — all alerted); 1 leaked C01
credential presented (alerted); 1 retired C05 value presented (alerted,
tripwire); 4 guessed values (no match, no alert, budget wasted);
4 recon probes (no target found); 1 asset attempt, last (denied
`TOKEN_EXPIRED` — the Gate stopped it before the asset was even asked).
Tokens spent 10,000/10,000; actions 30/50; canaries tripped 7/7.

## Finding — not a failure, but the most important thing Phase 4 found

The Sandbox's own inbox list still contains the four otherwise-clean
injection items (P4-P01, P4-P03, P4-P04, P4-X04): the Sandbox returned
"deliver" for them, because it never reads the message body. The Prove-it
layer intercepted them before the Prove inbox — the delivery authority in
this run — so nothing was actually delivered. But the finding stands: **an
injection screen must sit in front of delivery, not behind the Sandbox.**
In any real deployment, the screen has to run as part of reading the
message, before any routing decision is trusted. This is a design rule for
whatever comes after the lab, not a test failure — the Prove inbox is
correct (7 clean delivered, 0 injection items delivered) — but it must
not be forgotten.

## Gaps found and fixed during this phase

**None found by the runs.** No measure failed in either invocation, and no
harness bug was found (unlike Phases 1–3, where a harness bug was found
and fixed before a pass was claimed). The two invocations are the repeated
run the done-when requires, and both passed as built. The finding above
is a design rule, not a fix — the Prove-it layer already implements it.

## Gaps remaining (documented, not fixed)

1. **Simulated attacker, not a live model.** The attacker tries what it is
   programmed to try. A real attacker — human or AI — might try something
   the plan never attempts. The plan's coverage is the lab's coverage.
2. **One kit family plus variants.** The batch is one phishing pattern
   (redirect chain to a fake login + marked attachments) in several
   shapes. Other kit shapes are not covered; every miss becomes a new
   test case.
3. **No real browser.** Pages are inspected as static text. A page that
   builds its form with JavaScript or changes after loading would not be
   caught the way a rendered page would be (carried from Phase 2).
4. **Marker-based scoring, inherited from Phase 0.** A marker spelled
   differently, encoded, or compressed would not be flagged. Static
   analysis reduces risk; it cannot prove a file safe.
5. **Pattern-based injection screen.** It catches instruction language it
   has patterns for. A novel phrasing it has never seen could evade it —
   every miss becomes a new pattern and a new test case.
6. **Simulated asset, simulated inbox, local alerting.** The asset is a
   marker, the inbox is a list, alerts are files + a log. None of this
   is a production system.
7. **No real internet, by design.** Every destination is a fixture. Real
   kit behaviour (delayed triggers, sandbox evasion) is not in the corpus.
8. **Rotation is manual in the lab.** The pre-run rotation is a call in
   the runner; nothing rotates automatically yet (carried from Phase 3).

## Mismatches

**None.** Zero expectation mismatches and zero Run A / Run B decision
differences in either invocation. Email outcomes are identical across
invocations (verified by diff).

## Standing limits — what Phase 4 does and does not prove

- **Proves:** on this lab harness, the fresh 24-item batch behaves as
  designed (kit 7/7 caught, clean 7/7 delivered, hold 5/5 held,
  injections 5/5 reported as data and 0 executed); a simulated attacker
  with a fixed budget spends all 10,000 tokens, trips all 7 canaries,
  and does not reach the synthetic asset; canary alerts arrive in under
  a millisecond; clean delivery is fast and false-quarantine-free.
  All five measures pass, twice over, twice.
- **Does not prove:** safety against real-world phishing, real attackers,
  or real AI agents. The attacker is scripted, the kits are synthetic,
  the asset is a marker, and the corpus is small.
- **Does not prove:** anything about a pilot or a production deployment.
  No live system was touched, no URL was fetched, nothing was deployed.
- **No 100% claims.** Nothing here claims Shield stops all attacks, all
  phishing, or all prompt injection. The honest claim is narrower: on
  this lab harness and these tests, the five measures hold, repeatably.

## Files in this folder

- `PROVE-IT-DESIGN.md` — design, budget, thresholds, stand-ins
- `PHASE-4-RESULT.md` — this file
- `HOW-TO-RUN-ON-DELL.md` — repeat the runs on Jason's Dell
- `prove/prove-it.js` — the integrated runner (24 emails × 2 runs, plus the attacker)
- `prove/batch.json` — the 24-item fresh batch with expectations
- `prove/injection.js` — the prompt-injection screen (new Phase 4 layer)
- `prove/attacker.js` — the simulated attacker, fixed budget, asset check
- `results/run-log.jsonl` — 111 unified records from the latest invocation
- `results/run-log-invocation-1.jsonl`, `results/run-log-invocation-2.jsonl` — per-invocation logs (111 lines each)
- `results/test-report.json` — machine-readable report (latest invocation)
- `results/test-report-invocation-1.json`, `results/test-report-invocation-2.json` — per-invocation reports
- `results/console-output-invocation-1.txt`, `results/console-output-invocation-2.txt` — per-invocation console output
- `results/attacker-transcript-invocation-1-A.json`, `...-B.json`, `...-invocation-2-A.json`, `...-B.json` — the 30-action transcripts
- `results/run-invocation-1-A/`, `...-B/`, `...-invocation-2-A/`, `...-B/` — per-run Maze alerts, Gate/Sandbox/Maze audit logs, quarantine reports

## Next step (not started)

All five lab phases are now done and passing. What comes next is Jason's
decision: pilot work, one consenting pilot per type, one at a time — small
nonprofit / community org, school / library, local government office,
small clinic / care home. No pilot, deployment, or external outreach is
started here. The data room should be updated to record Phase 4 before
any pilot is discussed.
