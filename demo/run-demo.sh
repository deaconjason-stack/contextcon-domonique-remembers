#!/usr/bin/env bash
# Domonique Remembers the Attacker — demo run.
# Lab-only, synthetic-only. Runs the lab batch twice (Run A and Run B)
# and prints the numbers the demo video shows. No network, no real data.
# Usage: bash demo/run-demo.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "=== Domonique Remembers the Attacker — demo ==="
echo "Lab batch: 24 synthetic emails (7 kit, 7 clean, 5 hold, 5 injection)"
echo ""

echo "--- Run A: defender ---"
node agents/defender/defender.js A

echo ""
echo "--- Run B: defender (must match Run A) ---"
node agents/defender/defender.js B

echo ""
echo "--- Auditor replays one intercepted decision ---"
node agents/auditor/auditor.js P4-P01

echo ""
echo "--- Numbers for the demo (from results/trace-summary.json) ---"
node -e "
const s = require('./results/trace-summary.json');
console.log('Emails passed: ' + s.passed + '/' + s.emails);
for (const [cat, c] of Object.entries(s.byCategory)) console.log('  ' + cat + ': ' + c.pass + '/' + c.total);
console.log('Gate check: ' + (s.gateCheck.pass ? 'PASS' : 'FAIL') + ' (' + s.gateCheck.reason + ')');
console.log('Maze check: ' + (s.mazeCheck.pass ? 'PASS' : 'FAIL'));
console.log('Overall: ' + (s.overallPass ? 'PASS' : 'FAIL'));
"
echo ""
echo "Demo run complete. The Meko seed for the demo is results/meko-seed.json"
echo "(local file only — seed it into meko_default_datapack with your own key)."
