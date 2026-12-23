#!/usr/bin/env bash
# Domonique Remembers the Attacker — full test run.
# Lab-only, synthetic-only. Named suites: corpus, Phase 0-4,
# defender pipeline twice (decisions must match), auditor replay.
# Any failure exits non-zero.
# Usage: bash tests/run-all.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "=== ContextCon entry — tests/run-all.sh ==="
echo ""

# Python 3 lookup that also works on Windows, where python3 may be
# missing (or a Microsoft Store stub) and python / py -3 is the real one.
if python3 -c 'import sys; sys.exit(0 if sys.version_info[0] == 3 else 1)' >/dev/null 2>&1; then
  PYTHON=(python3)
elif python -c 'import sys; sys.exit(0 if sys.version_info[0] == 3 else 1)' >/dev/null 2>&1; then
  PYTHON=(python)
elif py -3 -c 'import sys; sys.exit(0 if sys.version_info[0] == 3 else 1)' >/dev/null 2>&1; then
  PYTHON=(py -3)
else
  echo "FAIL: Python 3 not found (tried python3, python, py -3)" >&2
  exit 1
fi

# 0. Corpus regenerates identically (proves the corpus is deterministic).
echo "--- 0. Corpus regeneration ---"
"${PYTHON[@]}" lab/corpus/generate-corpus.py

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

# 1b. Phase 1 Gate, Phase 2 Sandbox, Phase 3 Maze — direct suites
# (each runs its own internal Run A/B).
echo ""
echo "--- 1b. Phase 1 — Gate ---"
node lab/shield/phase-1-gate/gate/test-gate.js
echo ""
echo "--- 1c. Phase 2 — Sandbox ---"
node lab/shield/phase-2-sandbox/sandbox/test-sandbox.js invocation-entry
echo ""
echo "--- 1d. Phase 3 — Maze ---"
node lab/shield/phase-3-maze/maze/test-maze.js entry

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
# Repo-local copies (results/ is gitignored): /tmp in Git Bash is not
# the C:\tmp native Windows Node sees, so never compare across that gap.
cp results/trace-summary.json results/.trace-summary-A.json
cp results/meko-seed.json results/.meko-seed-A.json
echo ""
echo "--- 3b. Defender pipeline, Run B ---"
node agents/defender/defender.js B
node -e "
const fs = require('fs');
const a = JSON.parse(fs.readFileSync('results/.trace-summary-A.json', 'utf8'));
const b = JSON.parse(fs.readFileSync('results/trace-summary.json', 'utf8'));
const same = a.passed === b.passed && JSON.stringify(a.byCategory) === JSON.stringify(b.byCategory)
  && a.gateCheck.reason === b.gateCheck.reason && a.mazeCheck.alerted === b.mazeCheck.alerted;
if (!same) { console.error('FAIL: Run A and Run B trace summaries differ'); process.exit(1); }
console.log('Run A and Run B trace summaries match (decisions identical).');
const seedA = JSON.parse(fs.readFileSync('results/.meko-seed-A.json', 'utf8'));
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
rm -f results/.trace-summary-A.json results/.meko-seed-A.json
echo "ALL SUITES PASS — corpus, Phase 0-4, pipeline twice (identical decisions), auditor replay."
