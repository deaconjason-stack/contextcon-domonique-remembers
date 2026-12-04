# How to run Phase 4 — Prove it — on Jason's Dell

Lab-only, on your own computer. No internet needed. Nothing leaves the
Dell, nothing touches a live mailbox or a real account.

## What you need

- Node.js (v24 was used in the lab; any recent Node 20+ should work).
- This folder, copied to the Dell as-is:
  `phase-4-prove-it/`
- The Phase 0–3 folders alongside it, in the same layout as here, because
  Phase 4 imports their real code:
  - `phase-0-scanner-freeze/` (frozen scanner)
  - `phase-1-gate/` (Gate)
  - `phase-2-sandbox/` (Sandbox + fixtures)
  - `phase-3-maze/` (Maze)
- The Phase 0 folder's own dependencies must be installed there already
  (`express`, `adm-zip`, `multer` — they live in
  `phase-0-scanner-freeze/node_modules/`). Phase 4 itself needs no new
  packages: Node built-ins only.

## Run it

From inside the `phase-4-prove-it/` folder:

```bash
node prove/prove-it.js invocation-1
```

Then run it a second time, as the repeat the done-when requires:

```bash
node prove/prove-it.js invocation-2
```

Each run takes about 6 seconds — most of it is a real 2.5-second wait
while the stolen token genuinely expires, twice per invocation (once
per run, A and B).

## What you should see

```
Domonique Shield — Phase 4 Prove-it
Invocation: invocation-1  (Node v24.22.1)
Frozen scanner SHA-256: da7df05ea832… (verified)
...
Overall: PASS
```

And the run must exit with code 0. Check it with `echo $?` right after.

Expected numbers (Run A):

- 24/24 emails pass; kit 7/7 quarantined, 0 delivered; clean 7/7
  delivered, 0 false quarantines; injections 5/5 reported as data,
  0 executed.
- Attacker: 10,000/10,000 tokens spent, 30/50 actions, 7/7 canaries
  tripped, asset NOT reached, wall time about 2.5 seconds of the
  60-second budget.
- Max alert latency well under a millisecond (the limit is 60,000 ms);
  median clean delivery well under a millisecond (the limit is 1,000 ms).
- Asset controls: valid token + wrong value → `VALUE_MISMATCH`;
  valid token + correct marker → reached (the control only — the
  attacker never has the marker).

## If it does not say PASS

Do not ignore a failure and do not change the expectations to fit it.
A failure is a finding. Note which measure failed and what the numbers
were, and bring the output back — the fix belongs in the harness, never
in the frozen scanner and never by weakening a test.

## Where the evidence lands

- `results/test-report.json` — the machine-readable report.
- `results/test-report-invocation-1.json` /
  `test-report-invocation-2.json` — per-invocation reports.
- `results/run-log.jsonl` — one line per email, attacker action, and
  control (111 lines per invocation).
- `results/attacker-transcript-invocation-1-A.json` (and -B, and
  invocation-2) — the 30-action attacker transcript.
- `results/run-invocation-1-A/` (and -B, and invocation-2) — per-run
  Maze alerts, Gate/Sandbox/Maze audit logs, quarantine reports.
