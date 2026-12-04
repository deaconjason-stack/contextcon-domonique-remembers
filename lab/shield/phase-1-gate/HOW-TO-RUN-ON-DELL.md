# Domonique Shield — Phase 1 Gate: How to Run on the Dell

**Lab-only. No network, no real accounts, no install beyond Node. The same code that ran in this VM runs on the Dell.**

## What you need

- The Phase 1 folder, copied to the Dell as-is:
  `~/workspace/goals/domonique-shield-public-pilot/files/phase-1-gate/`
  (Copy the whole folder. Do not copy the Phase 0 folder into it.)
- Node.js (v24 was used here; any recent Node 20+ should work — the code uses built-ins only).
- No `npm install`. There are no dependencies.

## Steps

From a terminal on the Dell, in the phase-1 folder:

```sh
cd phase-1-gate

# 1. Generate the two synthetic lab accounts and their keypairs.
#    (Only needed once; re-running regenerates fresh keys.)
node gate/setup.js

# 2. Run the full test suite (11 tests, each run twice internally).
node gate/test-gate.js
```

## What you should see

```
Domonique Shield — Phase 1 Gate test run
Lab accounts: synthetic-test-mailbox, synthetic-lab-admin (SYNTHETIC only)

T01 PASS  Admin release, valid token in scope in time
...
T04 PASS  Stolen admin token presented after expiry (done-when test)
...
Tests passed: 11/11 (both runs)
Repeatable (A == B): 11/11
Done-when test T04 (stolen token expired): PASS
Overall: PASS
```

Exit code is `0` on PASS, `1` on any failure.

## To run it a second time (proving repeatability, as done here)

```sh
node gate/test-gate.js > results/console-output-invocation-2.txt 2>&1
echo "exit=$?"
diff results/console-output-invocation-1.txt results/console-output-invocation-2.txt
```

The two console outputs should be identical, and the two test reports
(`results/test-report.json` after each run) should match test for test.
The audit log (`results/run-log.jsonl`) is overwritten on each run —
that is expected; it records that run's 22 decisions (11 tests × 2 runs).

## If a test fails on the Dell

- Do not change the expectations to fit the result. Record the failure
  (copy the console output), and note which test and which reason code.
- The most likely cause is an old lab state: delete `gate/lab-state/`
  and re-run `node gate/setup.js`, then `node gate/test-gate.js`.
- If it still fails, the failure is the next build job — not something
  to explain away. Bring the console output back to Merlin.

## What this does NOT do on the Dell

- It does not touch any real mailbox, account, or passkey.
- It does not contact any server or the internet.
- It does not change anything outside the phase-1 folder.
- The private keys in `gate/lab-state/keys/` are synthetic lab keys
  only. Never use them for a real account.
