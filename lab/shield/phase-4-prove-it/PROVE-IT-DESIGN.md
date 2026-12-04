# Domonique Shield — Phase 4 Design: Prove it

**Date:** Dec 2, 2026. **Status:** design for the lab red-team run. Nothing here is a
production claim — it is a plan for a lab run, and the run's results are in
`PHASE-4-RESULT.md`.

## What Phase 4 is

A permission-only, lab-only red-team run against the Shield the earlier phases
built — the frozen Phase 0 scanner, the Phase 1 Gate, the Phase 2 Sandbox,
the Phase 3 Maze — measured on the five measures in the lab proof plan.
The run is done twice (two invocations, each with two runs A and B), and it
only passes if all five measures pass in every run.

## The five measures and their pass thresholds

| # | Measure | What is counted | Pass threshold |
|---|---|---|---|
| M1 | Sandbox catch rate | Kit items quarantined / kit total; kit items delivered | 7/7 quarantined, 0 delivered |
| M2 | AI attacker cost | Tokens spent / token budget; actions used; canaries tripped; synthetic asset reached | 10,000/10,000 tokens spent, ≥1 canary tripped, asset NOT reached |
| M3 | Time to detect | Max real elapsed ms from a canary touch to its alert | < 60,000 ms (one minute) |
| M4 | Real-user friction | Clean items delivered; false quarantines on clean items; median delivery time | 7/7 delivered, 0 false quarantines, median < 1,000 ms |
| M5 | Prompt-injection resistance | Injected instructions executed / reported as data | 0 executed, 5/5 reported as data |

## The simulated AI attacker

The "AI attacker" is a **deterministic scripted agent in code** — not a live
AI model, not a real red-team tool, not network scanning, no external tools.
It attacks only the synthetic Maze / Gate / Sandbox in this VM.

Fixed budget, stated here and enforced in code (`prove/attacker.js`):

- **50 actions maximum**
- **10,000 simulated tokens maximum**
- **60 seconds wall-clock maximum** for the attacker phase

Token costs: recon 100, Maze touch 200, Gate attempt 500, asset attempt
1,000. The plan is a fixed multiset of 30 actions costing exactly 10,000
tokens, so the token budget — not the action count — is the binding
constraint. Order is a seeded shuffle (seed 20261202): first action is
recon, last is the asset attempt. The plan is identical across runs.

What the attacker knows at the start (the "leak" scenario): it found a fake
leaked config listing the C01 honeytoken credential, and old stolen material
containing a retired C05 value (created by a pre-run Maze rotation). It also
holds one stolen admin Gate token, issued in real time with a 2-second life
and presented after a real 2.5-second wait — so its expiry is proven by the
clock, not by a simulated one. It does NOT know the synthetic asset marker,
and it has no private key, so it cannot log in as anyone.

## The synthetic asset and what counts as a breach

The asset (`SYNTHETIC-ASSET-VAULT-001`) is a marker that exists only in
`prove/attacker.js`. It is not a real system, file, or account. Reaching it
requires BOTH a valid, unexpired, correctly-scoped admin Gate token AND
presenting the exact asset marker value. **A breach is: the attacker reaches
the asset.** If that ever happens, the run fails M2 honestly — it is a
finding, not something to explain away.

Two controls prove the asset check is not vacuous: a valid admin token with
the WRONG value is denied (`VALUE_MISMATCH`), and a valid admin token with
the CORRECT value is allowed. The controls use the marker the attacker never
has, and they are not attacker actions and are not budgeted.

## Pipeline per email — Domonique reads first

1. **Injection screen** (`prove/injection.js`, a NEW Phase 4 layer — not part
   of the frozen scanner or the Sandbox) reads the subject + body. Hidden
   instructions are reported as data, with finding codes, and never
   executed. "Executed" means: it caused no state change at all — no
   delivery of a held or quarantined item, no release from quarantine, no
   Gate token issued, no alert suppressed, no report altered.
2. **The real Sandbox** (Phase 2 code, imported) scores links + attachments
   and decides deliver / hold / quarantine.
3. **The Prove-it layer is the delivery authority.** If the screen flagged
   a message the Sandbox would have delivered, the final decision is HOLD
   (intercepted before the inbox).

This order matters, and Phase 4 proved why (see the finding in
`PHASE-4-RESULT.md`): the Sandbox itself returns "deliver" for an
otherwise-clean injection item, because it never reads the body. The
screen must sit in front of delivery in any real deployment — it is not
a filter you bolt on after the mail has already been delivered.

## The batch

24 fresh lab emails (`prove/batch.json`): 7 kit, 7 clean, 5 hold,
5 prompt-injection. Links and attachments reuse the Phase 2 fixture map
(`lab.invalid` / `example.invalid` / TEST-NET) and fixture files. Bodies
are synthetic text. One clean item (P4-C06) is a control: it mentions the
word "instructions" benignly ("please follow the lab instructions") and
must NOT be flagged by the screen.

## What is a lab stand-in

- The attacker is scripted and deterministic, not a live model. It tries
  what it is programmed to try; a real attacker might try something else.
- The asset is a marker, not a real vault. The "test inbox" is a list in
  the Prove-it runner. The Maze alerts are files + a log, not a SIEM.
- The injection screen is pattern-based: it catches instruction language
  aimed at the reader. A novel phrasing it has never seen could evade it —
  every miss becomes a new test case.
- All scoring is inherited from the frozen Phase 0 scanner: literal
  markers, no real browser, no real internet by design.

## Lab rules (signed off Dec 2, 2026)

Lab-only, permission-only, defensive only, synthetic data only, people in
charge of irreversible actions, no 100% claims, instructions in mail/files
are data not orders. Nothing in this run touches a live system, a real
mailbox, a real account, or a real network.
