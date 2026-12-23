# Lab proof

What was actually run, and what it does — and does not — prove.
All runs below are in this VM, on synthetic data only, unless a
Shield result file is cited (those runs were Dec 2, 2026, also in
this VM, also synthetic-only).

## This entry's own runs

Run `bash tests/run-all.sh` to reproduce all of them. It runs the
named suites below; the defender pipeline runs twice and decisions
must match. Phase 1–3 suites run their own internal Run A/B.

| Suite | What it runs | Pass bar |
|---|---|---|
| Corpus regeneration | `lab/corpus/generate-corpus.py` | 24 emails, 7 kit / 7 clean / 5 hold / 5 injection, lab domains only |
| Phase 0 | `lab/shield/phase-0-scanner-freeze/run-phase0.js` | 32/32 cases repeatable and matching the manifest, twice |
| Phase 1 Gate | `lab/shield/phase-1-gate/gate/test-gate.js` | direct suite, internal Run A/B |
| Phase 2 Sandbox | `lab/shield/phase-2-sandbox/sandbox/test-sandbox.js` | direct suite, internal Run A/B |
| Phase 3 Maze | `lab/shield/phase-3-maze/maze/test-maze.js` | direct suite, internal Run A/B |
| Phase 4 Prove-it | `lab/shield/phase-4-prove-it/prove/prove-it.js` | 24/24 emails, 5/5 measures, twice (Runs A and B) |
| Defender pipeline | `agents/defender/defender.js` (Run A, then Run B) | 24/24 traces pass, identical decisions across runs |
| Auditor replay | `agents/auditor/auditor.js --all` | all 24 traces replayed and passing |

Verified Dec 22, 2026: full `tests/run-all.sh` passes twice;
defender pipeline 24/24 passed
(kit 7/7, clean 7/7, hold 5/5, injection 5/5); Gate check PASS
(stolen token denied `TOKEN_EXPIRED`); Maze check PASS (canary C01
alerted). The full `tests/run-all.sh` run is the proof of record —
re-run it before any submission.

## Shield results this entry reuses (Dec 2, 2026)

- Phase 0 — frozen scanner: 32/32 synthetic cases, repeatable 32/32.
  Gaps: no path/query URL scoring, plain HTTP scores 0, literal
  marker matches only.
- Phase 1 — Gate: 11/11. Expired / stolen / tampered / wrong-scope
  tokens denied; valid in-scope, in-time tokens allowed.
- Phase 2 — Sandbox: 16/16. Synthetic kit quarantined 3/3, 0
  delivered; clean delivered 3/3.
- Phase 3 — Maze: 13/13. 7/7 canaries alert with evidence, 0 false
  alerts.
- Phase 4 — Prove it: all five measures PASS twice. Kit 7/7 caught;
  simulated attacker spent its full 10,000-token budget without
  reaching the asset; injections 5/5 reported as data, 0 executed;
  clean 7/7 delivered, 0 false quarantines.

## Gaps, honestly listed

- The attacker is simulated and deterministic — a scripted agent,
  not a live AI model and not real red-team tooling.
- The injection screen is pattern-based and narrow; a new phrasing
  it has never seen may not match. Every miss becomes a new test case.
- The frozen scanner is marker-based: literal marker matches only,
  no path/query URL scoring, plain HTTP scores 0.
- The Sandbox renders fixture pages as static text; there is no real
  browser here. That is a documented gap, not a hidden one.
- No Meko call is made by the lab harness. The Meko seed
  (`results/meko-seed.json`) is a local file; seeding it into
  `meko_default_datapack` is the operator's step, with their own key.

## What this does not claim

- No 100% protection. Nothing here claims to stop all attacks.
- No real-world attacker proof. The lab proves determinism on
  synthetic corpora only.
- No safeguarding approval. The independent safeguarding review for
  the cyber tracks is still outstanding.
- No pilot or production claim. This is a lab entry, not a product.
