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
contest is about. The auditor demonstrates it: it replays a trace
Domonique wrote in an earlier session, without re-running the Sandbox.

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

Meko use must be visible, not decorative. The demo shows a second
agent answering from memory Domonique wrote in an earlier session,
and a trace replayed from the datapack — not from a slide.
