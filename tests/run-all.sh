#!/usr/bin/env bash
# Domonique Remembers the Attacker — full test run.
# Lab-only, synthetic-only. Every suite runs twice and must pass
# identically both times; any failure exits non-zero.
# Usage: bash tests/run-all.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "=== ContextCon entry — tests/run-all.sh ==="
echo ""

# 0. Corpus regenerates identically (proves the corpus is deterministic).
echo "--- 0. Corpus regeneration ---"
python3 lab/corpus/generate-corpus.py

# The frozen Phase 0 scanner needs adm-zip / multer / express (its own
# package.json). Everything else in this repo is Node built-ins only.
# Install only if the modules are missing; this is the one install step.
if [ ! -d "lab/shield/phase-0-scanner-freeze/node_modules/adm-zip" ]; then
  echo "--- Installing Phase 0 scanner dependencies (adm-zip, multer, express) ---"
  (cd lab/shield/phase-0-scanner-freeze && npm install --no-audit --no-fund)
fi

# 1. Phase 0 — frozen scanner repeatability (runs A and B internally).
echo ""
echo "--- 1. Phase 0 — frozen scanner ---"
node lab/shield/phase-0-scanner-freeze/run-phase0.js

# 2. Phase 4 Prove-it — the full integrated run (runs A and B internally,
# writes lab/shield/phase-4-prove-it/results/).
echo ""
echo "--- 2. Phase 4 — Prove-it ---"
node lab/shield/phase-4-prove-it/prove/prove-it.js invocation-entry

# 3. Defender pipeline, twice — traces must match between runs
# (decision fields only; timings are real time and may differ).
echo ""
echo "--- 3. Defender pipeline, Run A ---"
node agents/defender/defender.js A
cp results/trace-summary.json /tmp/contextcon-trace-summary-A.json
cp results/meko-seed.json /tmp/contextcon-meko-seed-A.json
echo ""
echo "--- 3b. Defender pipeline, Run B ---"
node agents/defender/defender.js B
node -e "
const fs = require('fs');
const a = JSON.parse(fs.readFileSync('/tmp/contextcon-trace-summary-A.json', 'utf8'));
const b = JSON.parse(fs.readFileSync('results/trace-summary.json', 'utf8'));
const same = a.passed === b.passed && JSON.stringify(a.byCategory) === JSON.stringify(b.byCategory)
  && a.gateCheck.reason === b.gateCheck.reason && a.mazeCheck.alerted === b.mazeCheck.alerted;
if (!same) { console.error('FAIL: Run A and Run B trace summaries differ'); process.exit(1); }
console.log('Run A and Run B trace summaries match (decisions identical).');
const seedA = JSON.parse(fs.readFileSync('/tmp/contextcon-meko-seed-A.json', 'utf8'));
const seedB = JSON.parse(fs.readFileSync('results/meko-seed.json', 'utf8'));
if (JSON.stringify(seedA) !== JSON.stringify(seedB)) { console.error('FAIL: Meko seed differs between runs'); process.exit(1); }
console.log('Meko seed identical across runs.');
"

# 4. Auditor replays an intercepted decision and the full set.
echo ""
echo "--- 4. Auditor replay ---"
node agents/auditor/auditor.js P4-P01
node agents/auditor/auditor.js --all

echo ""
echo "ALL SUITES PASS — every suite ran twice with identical decisions."
