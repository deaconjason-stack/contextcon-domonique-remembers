# Domonique Shield — Phase 2 Sandbox: How to Run on the Dell

**Lab-only, synthetic-only. No internet needed, nothing leaves the Dell.**

## What you need

- The Phase 2 folder, copied to the Dell as one folder:
  `phase-2-sandbox/` (from `~/workspace/goals/domonique-shield-public-pilot/files/`)
- Node.js (v24 was used here; any recent Node 20+ should work)
- The Phase 0 and Phase 1 folders in their same relative places, because
  Phase 2 imports them by relative path:
  - `../phase-0-scanner-freeze/frozen/security-core.js` (frozen scanner)
  - `../phase-1-gate/gate/gate.js` (real Gate logic, for the release tests)
- No `npm install` is needed for Phase 2 itself. The frozen scanner's own
  dependencies (`express`, `adm-zip`, `multer`) already live in
  `../phase-0-scanner-freeze/node_modules/` — do not reinstall them.

## Steps (run in the Ubuntu terminal on the Dell host)

```bash
# 1. Go into the Phase 2 folder
cd ~/domonique-shield-public-pilot/files/phase-2-sandbox

# 2. (Optional) Regenerate the synthetic fixtures — output must be identical
python3 sandbox/generate-fixtures.py
sha256sum fixtures/files/*

# 3. Run the suite, first invocation
node sandbox/test-sandbox.js invocation-1 | tee results/console-output-invocation-1.txt

# 4. Run the suite again, second invocation
node sandbox/test-sandbox.js invocation-2 | tee results/console-output-invocation-2.txt

# 5. Compare the two invocations — console and logs must match exactly
diff results/console-output-invocation-1.txt results/console-output-invocation-2.txt
diff results/run-log-invocation-1.jsonl results/run-log-invocation-2.jsonl
# (The two test-report files differ only in their "invocation" label.)
```

## What you should see

- Every test line ends in `PASS`, 16/16 in both Run A and Run B.
- `Kit quarantined: 3/3, kit delivered to inbox: 0, clean delivered: 3/3`
- `Done-when (kit caught, 0 inbox deliveries): PASS`
- `Overall: PASS`
- `diff` prints nothing for the console outputs and the run logs (identical).
- 5 quarantine reports appear in `results/reports/`:
  `quarantine-SYNTHETIC-K01.json`, `K02`, `K03`, `E01`, `E02`.

## If something fails

- Do **not** edit the frozen scanner (`../phase-0-scanner-freeze/frozen/`)
  or the Gate (`../phase-1-gate/gate/gate.js`) to make a test pass.
- The failure line names the test and what it expected vs. what it got.
  That failure is the next job — send the console output to Merlin.
- Check first that the folder layout above is intact: the two `../phase-0…`
  and `../phase-1…` folders must sit next to `phase-2-sandbox/`, or the
  imports will fail with "Cannot find module".
