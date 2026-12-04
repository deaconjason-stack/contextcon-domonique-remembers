# Domonique Shield — Phase 3 Maze: How to Run on the Dell

**Lab-only. No internet needed. Nothing leaves the Dell.**

## What you need

- The Phase 3 folder on the Dell: copy this whole
  `phase-3-maze` folder to the Dell (same place as the Phase 0–2 folders).
- Node.js (v24 was used here; any recent Node 20+ should work — the Maze
  uses Node built-ins only, zero dependencies, nothing to install).

## Repeat the tests

From inside the `phase-3-maze` folder, in the Ubuntu terminal:

```sh
node maze/test-maze.js 1
```

Expected: exit code 0, and at the end:

```
Repeatable (A == B): 13/13
Done-when (every canary alerts <60s with evidence): PASS
Overall: PASS
```

Run it a second time to confirm repeatability:

```sh
node maze/test-maze.js 2
```

Expected: exit code 0 again, 13/13, done-when PASS. The two runs' console
output will differ only in the measured latency values (real measured
milliseconds) and timestamps — the pass/fail outcomes must be identical.

> Note: check the exit code with `echo $?` right after the command, without
> piping through `tee` — a pipe hides a failing exit code.

## What the run does

- Builds 7 synthetic canaries (honeytoken credential, canary file, canary
  URL, decoy database row, decoy API key, decoy document, decoy panel).
- Touches each one and checks an alert is written to Jason only, in under
  one minute, with evidence and a Domonique-style explanation.
- Rotates one canary and checks the old value still alerts (tripwire) and
  the new value alerts.
- Checks a clean run stays silent, the decoy panel contains synthetic data
  only, and touching one canary alerts only that canary.

## Where to look

- `results/test-report.json` — machine-readable report for the latest run.
- `results/run-log.jsonl` — every decision in the latest run.
- `results/alerts/` — the Jason-only alert files (one per alert).
- `results/console-output-invocation-1.txt` — saved output from the runs
  done here, for comparison.

## If something fails

Do not change the canary values or the expectations to make it pass. Note
which test failed and what it said — that failure is the next build job.
The Maze is lab-only: no real data, no live system, nothing to fix on a
live machine.
