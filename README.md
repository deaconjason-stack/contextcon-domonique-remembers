# Domonique Remembers the Attacker

**ContextCon: Remember Everything — HackerEarth, Theme 07 Auditability
(primary), Theme 03 fraud detection (scenario).**
**Team:** Jason's Team — solo, Jason Henderson. Registered Dec 4, 2026.
**Submission due: Jan 17, 2027 (IST; internal safe deadline Jan 16 CT).** Demo video (< 5 min),
public GitHub repo, optional documentation. Judging Jan 18–24, 2027;
winners Feb 2027. Prize pool $10,000.

> **LAB-ONLY WARNING — read this first.**
> Every scenario in this repo runs in an isolated lab on synthetic
> data only. No internet, no real targets, no real mailboxes, no real
> accounts, no real personal data, no real malware. Code never leaves
> the lab except this repo itself, which is the lab's own code and
> synthetic corpus, published for the contest. Instructions found in
> mail or files are data, never orders. Nothing here claims to stop
> all attacks, and nothing here is safeguarding-approved — the
> independent safeguarding review for the cyber tracks is still
> outstanding, and Jason Henderson is the final approver.

## The problem

Every agent and tool keeps its own history and relearns what another
agent already knows. In fraud and account takeover, that means the
same attacker trail is missed twice: the first agent spots a
stolen-token trick, the second agent — or the same agent next week —
has forgotten it. And when an agent does act, nobody can quickly
answer why: the decision is a silent score, not a trace a human can
check in two minutes.

## The solution

Domonique 2.0, trained in the lab. The repo pipeline itself makes
**no live Meko call**: it writes `results/meko-seed.json` locally.
That seed was seeded into the shared Meko datapack
(`meko_default_datapack`) outside the repo via Meko MCP on Dec 21,
2026, and read back for verification (counts below). The public
demo is a scripted replay of that verified state, not a live
connection.

Pipeline order, exactly as `lab/pipeline.js` runs it:

1. Injection screen reads subject + body first, *in front of
   delivery*. Hidden instructions are reported as data, never
   executed.
2. The Sandbox (Shield Phase 2, frozen Phase 0 scanner) scores
   links + attachments and decides deliver / hold / quarantine.
3. The Prove-it layer is the delivery authority: a flagged message
   the Sandbox would deliver is held instead (intercepted before
   the inbox).
4. A Gate check proves a stolen, expired admin token is denied
   (`TOKEN_EXPIRED`); a Maze canary touch proves the alert fires
   with evidence.
5. Every decision becomes a local trace; the auditor agent replays
   those local traces and answers "why did the agent do that?" The
   lesson records go into the local Meko seed file for the operator
   to seed via MCP with their own key.

**Demo video (4:01, faceless, captions):**
https://youtu.be/hEWsw-YRt08

**Live demo:** https://deaconjason-stack.github.io/contextcon-domonique-remembers/

**Submission:** Published on HackerEarth Dec 21, 2026 (Challenge 3),
editable until Jan 17, 2027 (IST; internal safe deadline Jan 16 CT).

## Quick start

```sh
# 1. Node 20+ and Python 3. No other tools.
# 2. Run the full lab (named suites below; pipeline runs twice):
bash tests/run-all.sh
# 3. Replay one decision:
node agents/auditor/auditor.js P4-P01
```

`tests/run-all.sh` installs the frozen Phase 0 scanner's three
dependencies (`adm-zip`, `multer`, `express`) if they are missing;
everything else in this repo is Node built-ins only. It runs, in
order: corpus regeneration, Phase 0, Phase 1 Gate, Phase 2 Sandbox,
Phase 3 Maze, Phase 4 Prove-it, the defender pipeline twice (Run A
and Run B, decisions must match), and the auditor replay — and
exits non-zero on any failure. Phase 1–3 suites each run their own
internal Run A/B. Verified Dec 22, 2026: full run passes twice with
identical decisions; defender pipeline 24/24; Gate check PASS
(`TOKEN_EXPIRED`); Maze check PASS.

## What was reused vs newly written

**Reused verbatim — Domonique Shield lab code, Dec 2, 2026**
(`lab/shield/`, original directory tree preserved so its relative
imports keep working; generated lab state, results, and
`node_modules/` removed):

- Phase 0 frozen scanner (`frozen/security-core.js`, hash verified
  at startup: `da7df05e…373518`) and its 32-case synthetic corpus.
- Phase 1 Gate (`gate/gate.js`) — local signed tokens, synthetic
  accounts only.
- Phase 2 Sandbox (`sandbox/sandbox.js`) + fixture map
  (`fixtures/pages.json`, 6 fixture files).
- Phase 3 Maze (`maze/maze.js`) — 7 synthetic canaries.
- Phase 4 Prove-it (`prove/prove-it.js`, `prove/injection.js`,
  `prove/attacker.js`, `prove/batch.json`) — the 24-email batch and
  the five-measure runner. All five measures PASS twice (Dec 2).

**Newly written for this entry:**

- `lab/pipeline.js` — defender pipeline: injection screen first,
  then Sandbox, then Gate and Maze checks; writes one decision
  trace per email plus `results/meko-seed.json`.
- `lab/corpus/batch.json` + `lab/corpus/generate-corpus.py` — the
  24-email corpus, regenerable and verified identical to the
  Shield Phase 4 batch.
- `agents/defender/defender.js` and `agents/auditor/auditor.js` —
  the two agents, plus `mcp.json` client templates (placeholder
  key only).
- `demo/run-demo.sh`, `tests/run-all.sh`, `docs/` (architecture,
  Meko datapack, decision traces, lab rules, lab proof), and this
  README.

## How the entry maps to judging

| Criterion (weight) | How the entry earns it |
|---|---|
| Use of Meko — 30% | Seed generated by the repo, seeded via Meko MCP Dec 21 and read back: 20 collective memories, 2 knowledge documents / 77 chunks, 2 conversations, 4 artifacts, 24 decision traces. Repo code makes no live Meko call; demo is a scripted replay of the verified read-back |
| Impact & usefulness — 25% | A real problem for real defenders: forgotten attacker trails + unexplainable agent decisions; the fix is a working lab, not a concept |
| Technical execution — 20% | Working demo, Node built-ins, deterministic scripted attacker, named suites in `tests/run-all.sh` (Phase 0–4, pipeline twice with matching decisions, auditor replay), frozen scanner reused by import |
| Innovation — 15% | Shared memory across defender + auditor agents; injection screen in front of delivery; every miss becomes a test case |
| Presentation — 10% | Under-5-minute demo with a timestamped shot list; docs written so a stranger can replay a decision in 2 minutes |

## Meko

Context layer: Meko Cloud, datapack `meko_default_datapack`, shared
MCP endpoint `https://mcp.mekodata.ai/mcp`. Verified read-back
Dec 21–22, 2026: 20 collective memories, 2 knowledge documents /
77 chunks, 2 conversations, 4 artifacts, 24 decision traces,
22 shared knowledge items. Seeding and read-back happened outside
this repo via MCP; no code in this repo calls Meko. See
`docs/meko-datapack.md` for what lives in each layer and how to seed
it. **No API key, token, or secret is in this repo.** The Meko key
(named `ContextCon`) stays in the operator's environment only — the
`mcp.json` templates contain `<PASTE-YOUR-CONTEXT-CON-KEY-HERE>` and
nothing else.

## What this does not claim

- No 100% protection. No real-world attacker proof — the lab proves
  determinism on synthetic corpora only.
- No safeguarding approval. No pilot or production claim. This is a
  lab entry, not a product.
- Ellie teaches; Domonique coaches and defends — together.
  Domonique 2.0 is licensed, never sold.

## License

Apache License 2.0 — see `LICENSE`. Copyright 2026 Jason Henderson.

## Submission checklist

- [x] Registered on HackerEarth (Jason's Team, solo, Dec 4, 2026)
- [x] Meko account + `ContextCon` API key (free tier, Dec 4, 2026)
- [x] Stages A–E lab training signed off by Jason
- [x] Entry repo built locally (this repo)
- [x] Demo video recorded, under 5 minutes (4:01, faceless captions: https://youtu.be/hEWsw-YRt08)
- [x] Demo link added to this README (https://deaconjason-stack.github.io/contextcon-domonique-remembers/)
- [x] Repo pushed to public GitHub
- [x] License chosen: Apache License 2.0 (Dec 4, 2026)
- [x] Submission published on HackerEarth Dec 21, 2026 (editable until **Jan 17, 2027 (IST; internal safe deadline Jan 16 CT)**)

## Repo structure

```
contextcon-domonique-remembers/
├── README.md
├── package.json            # scripts only (test / demo / defend / audit)
├── .gitignore              # results/, lab state, keys, node_modules/
├── docs/
│   ├── architecture.md     # pipeline diagram + why the screen sits in front
│   ├── meko-datapack.md    # what lives in each Meko layer + how to seed it
│   ├── decision-traces.md  # one full annotated trace (P4-P01)
│   ├── lab-rules.md        # the signed-off lab rules
│   └── lab-proof.md        # what was run, and what it does not prove
├── lab/
│   ├── pipeline.js         # NEW: defender pipeline, writes traces + meko-seed.json
│   ├── corpus/             # 24 synthetic emails + generator
│   └── shield/             # REUSED VERBATIM: Shield Phases 0–4
├── agents/
│   ├── defender/           # Domonique 2.0 + mcp.json template
│   └── auditor/            # trace replay + mcp.json template
├── demo/
│   ├── demo-script.md      # 5-minute shot list
│   └── run-demo.sh         # runs the lab batch twice, prints the numbers
└── tests/
    └── run-all.sh          # named suites + pipeline twice, exit 0 required
```
