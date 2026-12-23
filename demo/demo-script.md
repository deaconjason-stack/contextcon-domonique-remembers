# Demo script — "Domonique Remembers the Attacker" (under 5 minutes)

Record the demo by replaying the lab, not by performing it live for
the first time. Run `bash demo/run-demo.sh` first; the numbers below
come from that run. Ellie and Domonique appear together, as one story.

| Time | Shot | What the viewer sees | Script line |
|---|---|---|---|
| 0:00–0:30 | The problem | Ellie + Domonique together, one line each. The synthetic lab, stated on screen. | Ellie: "Agents forget what they learned yesterday." Domonique: "And when they act, nobody can say why. Watch me remember — and show my work." |
| 0:30–1:15 | The attack | Scripted attacker tries the stolen token + injection message. On screen: token denied (expired), injection reported as data, 0 executed. | "A stolen admin token, already expired. A hidden instruction in the mail. Neither one worked." |
| 1:15–2:30 | The memory | Domonique's seeded Meko memory is shown (scripted replay of verified read-back, not a live call): this trail was seen before. The trace is shown — what she saw, what matched, what she did. Second agent joins and reads the same memory without relearning it. | "I have seen this trail before. I do not have to learn it twice — and neither does the next agent." |
| 2:30–3:30 | The audit | Auditor agent replays the trace (P4-P01) and answers "why did the agent do that?" in under two minutes, with evidence on screen. Maze canary touches shown with timestamps. | Auditor: "She held it because the message told her to deliver it. The Sandbox would have delivered it. She read it first." |
| 3:30–4:15 | The fix | Token expiry shortened, new injection phrasing saved as a test case, lesson written into the seed records for Meko. Clean items delivered, 0 false quarantines. | "The fix is not a bigger wall. It is a memory: the next agent starts where I stopped." |
| 4:15–4:45 | The numbers | Synthetic lab results, stated honestly: kit caught, attacker budget spent without reaching the asset, detection latency, clean delivery. No 100% claims. | Show the `tests/run-all.sh` summary. "Synthetic lab, run twice, identical decisions. That is what we can claim — and all we claim." |
| 4:45–5:00 | The ask | What Domonique + Ellie do next, and the repo link. | "Ellie teaches. I defend. Together, we remember — so the next student, and the next agent, starts smarter." |

## Before recording

- [x] `bash tests/run-all.sh` passes in full (pipeline twice, identical decisions).
- [x] `results/meko-seed.json` seeded into `meko_default_datapack` (Dec 21, 2026, via MCP; read back verified)
  (operator's step, own ContextCon key — never on screen).
- [ ] No API key, token, or secret visible in any shot. Check every
  screen recording frame for a key before publishing.
- [x] Demo video link: https://youtu.be/hEWsw-YRt08 (4:01, faceless, captions)
