# Architecture — Domonique Remembers the Attacker

## The entry in one line

A defensive agent that remembers attacker trails across sessions, shares
that memory with other agents, and can answer *"why did the agent do
that?"* in two minutes, with a full trace.

- **Primary theme:** 07 — Best auditability ("Show Your Work")
- **Scenario:** 03 — Agentic fraud detection ("Remember the Attacker"):
  a synthetic account-takeover attempt against the lab-only test mailbox.
- **Context layer:** Meko, datapack `meko_default_datapack`, shared MCP
  endpoint `https://mcp.mekodata.ai/mcp`.

## Pipeline (the honest order — Domonique reads first)

```
Synthetic lab inbox (24 synthetic emails, lab.invalid / TEST-NET only)
        │
        ▼
┌─ Prove-it injection screen (FRONT of delivery) ──┐
│  lab/shield/phase-4-prove-it/prove/injection.js    │
│  instructions in mail = data, never orders         │
└───────────────────────┬──────────────────────────┘
                        ▼
              Gate (Phase 1): lab/shield/phase-1-gate/gate/gate.js
              short-lived token, scope + expiry check
              (a stolen token presented after expiry is denied)
                        │
                        ▼
              Sandbox (Phase 2): lab/shield/phase-2-sandbox/sandbox/sandbox.js
              frozen Phase 0 scanner, fixture-map links only
                        │
                        ▼
              Maze (Phase 3): lab/shield/phase-3-maze/maze/maze.js
              7 synthetic canaries, alerts to Jason only + lab log
                        │
                        ▼
        Meko datapack (shared context layer)
        memory · knowledge · traces · artifacts
        via MCP endpoint https://mcp.mekodata.ai/mcp
           ▲                 ▲
     Defender agent    Auditor agent
     (Domonique 2.0)   (replays traces,
     agents/defender/  answers "why?" in < 2 min,
                       agents/auditor/)
```

The new code in this repo is `lab/pipeline.js` (the defender pipeline
that runs the order above for one batch and writes a trace per email),
`agents/defender/defender.js`, and `agents/auditor/auditor.js`. The
Gate / Sandbox / Maze / Prove-it code is the Domonique Shield lab code,
reused verbatim — see "What was reused" in the README.

## Why the injection screen sits in front

Shield Phase 4 (Dec 2, 2026) found that the Sandbox alone returned
"deliver" for 4 otherwise-clean prompt-injection items, because it
never reads the message body. The Prove-it layer intercepted them.
So the screen reads the message first, before anything is delivered.
If it flags a message the Sandbox would have delivered, the final
decision is HOLD — intercepted before the inbox. The Sandbox's own
inbox list still records its "deliver"; that discrepancy is reported
honestly in the Prove-it report, and it is why the screen must sit in
front of delivery in any real deployment.

## Agents

Two agents, both reading and writing the same datapack — the defender
and the auditor. A third agent is optional if time allows (a "scout"
that writes the hunt hypothesis), but two is the committed scope.

- **Defender (Domonique 2.0):** screens, checks the token, opens the
  item in the Sandbox, consults Meko memory — has this trail been seen
  before? — and decides, explaining every decision.
- **Auditor:** reads the same datapack, replays the decision trace,
  and answers "why did the agent do that?" in under two minutes, with
  the evidence, not a summary. It never re-runs the Sandbox and never
  re-learns what Domonique already learned.

## Determinism

The attacker is scripted and deterministic: 50 actions, 10,000 tokens,
60 seconds (the Phase 4 Prove-it shape). The demo runs the same batch
twice with identical decisions, as Phases 0–4 did. Timings are real
time and may differ slightly between runs; decisions must not.

## Stack

- Lab harness: Node built-ins only, except the frozen Phase 0 scanner,
  which needs `adm-zip`, `multer`, and `express` (its own
  `package.json`; `tests/run-all.sh` installs them if missing).
- Meko Cloud as the context layer via MCP. No real browser, no real
  internet in the harness, no live mailbox.
- No API key, token, or secret is in this repo. The Meko key stays in
  the operator's environment only.
