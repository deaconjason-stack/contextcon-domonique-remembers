# Domonique Shield — Phase 3 Result: Maze

**Date:** Dec 2, 2026 (runs executed in this VM, America/Chicago; Node v24.22.1)
**Status: PASS** — 13/13 tests pass in both runs, repeatable 13/13, done-when PASS,
across two separate runner invocations, both exit 0.
**Scope:** Lab-only, defensive, synthetic-only. No live systems, no real data,
no deployment, no spend, no 100% claims.

## What was built

A Maze lab harness (`maze/maze.js`, Node built-ins only, zero dependencies):

- **7 canary touch points:** C01 honeytoken credential, C02 canary file,
  C03 canary URL, C04 decoy database row, C05 decoy API key, C06 decoy
  document, PANEL-01 decoy admin panel (`maze/decoy-panel.html`). All values
  synthetic, all addresses `lab.invalid` / TEST-NET.
- **Touch detection** by canary id or by presenting the value. Any touch
  writes an alert to Jason only (lab log + `results/alerts/` file) with
  **real measured latency** (`performance.now()`), masked-value evidence +
  SHA-256 for matching, and a first-person Domonique-style explanation.
- **Rotation** on a 7-day lab schedule: retire a value, issue a fresh one;
  the retired value stays live as a tripwire and still alerts if used.
- **Alert routing:** Jason only, `externalSend: false` on every alert.
  No other recipient, no external send.

## Runs — firsthand, in this VM

Runner: `maze/test-maze.js`. It runs the 13-test suite twice per invocation
(Run A and Run B), logs every decision to `results/run-log.jsonl`, writes
`results/test-report.json`, and exits non-zero on any mismatch.

| Run | Exit | Tests passed | Repeatable (A == B) | Done-when |
|---|---|---|---|---|
| Runner invocation 1 | 0 | 13/13 | 13/13 | PASS |
| Runner invocation 2 (re-run) | 0 | 13/13 | 13/13 | PASS |

Per-test pass/fail outcomes are identical across both invocations. Console
output and audit logs differ only in measured latency values, timestamps,
and rotation suffixes — expected, because latency is real measured time and
rotated values are freshly generated. Phase 0 frozen files were re-checked
after the runs and are unchanged (security-core.js `da7df05e…373518`,
test-security.js `2f4f6c5c…35a38`).

One harness bug was found and fixed during the work, before any pass was
claimed: the first run failed T09 because a retired value's alert was
marked "active" — the status came from the canary object instead of from
the value that was actually used. Fixed by recording the status of the
*value* used ("retired" for a tripwire touch). No test expectation was
changed — the fix was in the harness, and both passing invocations ran
after it. (That failing run's console output was not preserved as a file;
the results folder was cleaned before the two passing invocations.)

## Per-test results (invocation 1)

All 13 tests: Run A and Run B gave the same outcome, and all matched the
expected outcome, in both invocations.

| Test | Case | Expected | Run A | Run B |
|---|---|---|---|---|
| T01 | Touch C01 honeytoken credential | ALERT <60s, evidence | ALERT, 0.428 ms | ALERT, 0.009 ms |
| T02 | Touch C02 canary file | ALERT <60s, evidence | ALERT, 0.016 ms | ALERT, 0.009 ms |
| T03 | Touch C03 canary URL | ALERT <60s, evidence | ALERT, 0.008 ms | ALERT, 0.006 ms |
| T04 | Touch C04 decoy database row | ALERT <60s, evidence | ALERT, 0.007 ms | ALERT, 0.005 ms |
| T05 | Touch C05 decoy API key | ALERT <60s, evidence | ALERT, 0.008 ms | ALERT, 0.005 ms |
| T06 | Touch C06 decoy document | ALERT <60s, evidence | ALERT, 0.007 ms | ALERT, 0.005 ms |
| T07 | Stolen API key value presented | ALERT <60s, evidence | ALERT, 0.011 ms | ALERT, 0.008 ms |
| T08 | Decoy panel accessed | ALERT <60s, evidence | ALERT, 0.007 ms | ALERT, 0.004 ms |
| T09 | Rotation: retired value alerts, new value alerts | ALERT both | ALERT both | ALERT both |
| T10 | Clean run: no touches, no alerts; unknown value, no alert | 0 alerts | 0 alerts | 0 alerts |
| T11 | Decoy panel contains synthetic data only (scan) | PASS | PASS, 3 fake emails all @lab.invalid | PASS |
| T12 | Alert routing: all alerts Jason-only, none external | 10 alert files Jason-only | 10 files | 10 files |
| T13 | Touching one canary alerts only that canary | 1 alert | 1 alert | 1 alert |

## Done-when — PASS

- **Canaries tested: 7/7** (C01–C06 + PANEL-01), each alerting with evidence.
- **Max alert latency: 0.428 ms** (invocation 1, Run A); 0.338 ms (invocation 2,
  Run A). Both far inside the one-minute limit.
- **False alerts: 0** — clean run raised no alerts, an unknown value raised
  no alert, and touching one canary alerted only that canary.
- **Rotation:** retired value still alerts (tripwire), new value alerts.
- **Alert routing:** 10 alert files per run, all recipient "Jason (lab only)",
  all `externalSend: false`.

## Mismatches

**None** in either passing invocation. Zero expectation mismatches and zero
Run A / Run B differences. (The one pre-fix T09 failure is described above;
it was a harness bug, fixed, and both passing invocations ran after the fix.)

## Gaps and limits (documented, not fixed in this phase)

1. **Simulated touches, not a real attacker.** Touches are made by the test
   runner. A real attacker might find canaries the Maze did not plant, or
   avoid the ones it did.
2. **Local alerting, not a production SIEM.** Alerts are files and a log.
   There is no paging, ticketing, or on-call routing, and no durability
   beyond the lab folder.
3. **Rotation is manual in the lab.** The 7-day schedule is a rule on paper
   plus a `rotate()` call in tests; nothing rotates automatically yet.
4. **Seven canaries, one kit shape each.** Other decoy types (fake backups,
   fake password vaults, fake internal wikis) are not covered yet.
5. **No real browser or network.** The panel is a static file; it is never
   served, and no touch crosses a network.
6. **Revocation is in-memory.** Retired values live in the lab process;
   restarting the Maze would need the registry reloaded to keep tripwires.

## Standing limits — what Phase 3 does and does not prove

- **Proves:** on this lab harness, touching any planted canary alerts
  within one minute with evidence (7/7, max 0.428 ms), rotation keeps old
  values dangerous to their thief, clean runs stay silent, and alerts go
  to Jason only. 13/13, twice over, twice.
- **Does not prove:** that a real attacker would trip the Maze, or that
  any real system is protected. No real system was touched.
- **Does not prove:** anything about Phase 4 (Prove it). That is not built.
- **No 100% claims.** Nothing here claims the Maze stops attackers or
  catches every intrusion. The honest claim is narrower: on this lab
  harness and these 13 tests, the Maze's detection, rotation, and alerting
  behave as designed, repeatably.

## Files in this folder

- `MAZE-DESIGN.md` — design, lab stand-ins vs. real thing
- `PHASE-3-RESULT.md` — this file
- `HOW-TO-RUN-ON-DELL.md` — repeat the runs on Jason's Dell
- `maze/maze.js` — the Maze (Node built-ins only)
- `maze/decoy-panel.html` — one fake admin panel (synthetic data only)
- `maze/test-maze.js` — test runner (13 tests × 2 runs per invocation)
- `results/run-log.jsonl` — audit decisions from the latest invocation
- `results/run-log-invocation-1.jsonl`, `results/run-log-invocation-2.jsonl` — per-invocation audit logs
- `results/test-report.json` — machine-readable report (latest invocation)
- `results/test-report-invocation-1.json`, `results/test-report-invocation-2.json` — per-invocation reports
- `results/console-output-invocation-1.txt`, `results/console-output-invocation-2.txt` — per-invocation console output
- `results/alerts/` — Jason-only alert files, per invocation and run

## Next step (not started)

Phase 4 — Prove it — waits on Jason's go. Done-when: results measured on
the five measures from the lab proof plan (sandbox catch rate, AI attacker
cost, time to detect, real-user friction, prompt-injection resistance),
published internally, gaps fixed, run repeated. Phase 3's job is done:
the Maze is built, tested firsthand, and proven repeatable.
