# Meko datapack — `meko_default_datapack`

Synthetic data only. No real data, no real mailboxes, no live inboxes
in this datapack — ever. That was Jason's confirmed decision (Dec 4,
2026): Meko Cloud is used for synthetic lab data only, because Shield
Decision 3 keeps the Sandbox on the Dell only.

## What lives in each Meko layer

| Meko layer | What goes in it | Example |
|---|---|---|
| Conversations | Verbatim lab exchanges: Domonique's explanations, the auditor's questions | "Token presented after expiry — denied, TOKEN_EXPIRED" with her reason |
| Memory (private → shared) | Attacker patterns and fixes that worked | Stolen-token-after-expiry pattern; injection phrasing + the test case it became |
| Knowledge | Course + Shield reference material | eh-1…eh-18 lessons, hardening checklists, Phase 0–4 results, MITRE ATT&CK mappings |
| Decision traces | Reasoning + tokens for every decision | Gate allow/deny, Sandbox quarantine/deliver, Prove-it interception — each with what was seen, what matched, what was done, what a human checks next |
| Artifacts | Versioned lab outputs | Scope document, scan report, incident-response plan, capstone report, demo script |

## How a second agent reuses it

A second agent that joins the datapack later does not relearn what
Domonique already learned — it reads the same memory. That is the
"one agent's learning becomes every agent's advantage" idea the
contest is about. Verified Dec 21–22, 2026 by MCP read-back:
20 collective memories, 2 knowledge documents / 77 chunks,
2 conversations, 4 artifacts, 24 decision traces, 22 shared
knowledge items. Honest boundary: no code in this repo calls Meko.
The pipeline writes the local seed file; seeding and read-back are
operator steps via MCP. The auditor in this repo replays local
trace files — the same records seeded into Meko — without
re-running the Sandbox.

## How to reproduce the datapack (operator's step)

1. Run the defender: `node agents/defender/defender.js`
   This writes `results/meko-seed.json` — the exact records that
   belong in the datapack (memory, knowledge, decision traces,
   artifacts). It is a local file only; nothing is sent to Meko.
2. With your own ContextCon API key, seed `results/meko-seed.json`
   into `meko_default_datapack` via the MCP endpoint
   `https://mcp.mekodata.ai/mcp` (see `agents/defender/mcp.json`
   for the client template).
3. Verify in a new session: ask for the stolen-token pattern and the
   injection phrasing from the last run. The datapack must answer
   from memory, not from a fresh scan. The Stage A–E seed files
   (`meko-seed-stage-*.md` in the training plan) give the recall
   check for each stage's seeds.
4. Never paste the API key into this repo, a screenshot, or a
   write-up. The key is named `ContextCon` and is held by Jason only.

## What Meko use looks like in the demo (30% of the score)

Meko use must be visible, not decorative. The demo is a scripted
replay of the verified seeded state (fresh-auditor miss-then-fix
included), labelled as a replay — it is not a live Meko connection,
and no slide claims otherwise.
