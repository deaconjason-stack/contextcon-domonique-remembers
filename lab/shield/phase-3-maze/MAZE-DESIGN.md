# Domonique Shield — Phase 3 Maze Design

**Lab-only, defensive, synthetic-only. No live systems, no real data, no deployment.**

## What the Maze is

The Maze is a set of decoys planted where an attacker would look for something
valuable. Every decoy is fake. Nothing in the Maze is a real account, file,
record, or credential, and no real person should ever touch one — so any touch
is evidence someone is snooping where they should not be.

Domonique watches the Maze the way a responsible person would: she knows
what is real and what is a decoy she planted, and when a decoy is touched she
explains what happened, what it means, and why it matters — in plain words,
not just a silent score.

## The canaries (7 touch points)

| ID | Type | What it is (synthetic) |
|---|---|---|
| C01 | Honeytoken credential | Fake login: synthetic-test-user-001@lab.invalid / SYNTHETIC-PASS-… |
| C02 | Canary file | Fake document: SYNTHETIC-Q3-budget-draft.txt |
| C03 | Canary URL | Unique tracking link: https://lab.invalid/canary/SYNTHETIC-URL-TOKEN-001 |
| C04 | Decoy database row | Fake customer: Synthetic Test Customer 001, SYNTHETIC-CUST-001 |
| C05 | Decoy API key | Fake key: SYNTHETIC-API-KEY-4D2E-8B1A-6C9F |
| C06 | Decoy document | Fake handbook marker: SYNTHETIC-DOC-EMPLOYEE-HANDBOOK-001 |
| PANEL-01 | Decoy panel | One fake admin panel page (`maze/decoy-panel.html`), all content synthetic |

All values are labelled SYNTHETIC. All addresses use `lab.invalid` /
`example.invalid` or TEST-NET (`192.0.2.x`, `203.0.113.x`). The panel was
scanned in tests (T11) for any real-world term or non-lab address — none found.

## How a touch is detected

- **By id** — a file is read, a panel is loaded, a record is opened: the Maze
  is told which canary was touched.
- **By value** — a stolen credential or key is presented: the Maze matches the
  presented value against its registry (active values and retired tripwire
  values) and alerts on a match. A value matching nothing raises no alert.
- **Decoy panel** — loading the panel is itself a touch (PANEL-01).

## What an alert contains

Every alert is written to the lab log and to a Jason-only alert file
(`results/alerts/`). No alert is sent anywhere else; `externalSend` is always
false. An alert carries:

- Timestamp of the touch and of the alert, and the **measured latency**
  (real elapsed time, `performance.now()`), which must be under one minute.
- Canary id, type, label, status (active / retired), and rotation count.
- Source of the touch (in the lab: `lab-simulated-attacker`).
- Recipient: Jason (lab only).
- **Evidence:** the touched value masked (first 6 … last 4 characters) plus
  its SHA-256, so a later check can match a presented value against the alert
  without the full value travelling in clear text. The exact value is never
  printed in full.
- **Explanation:** a first-person Domonique-style explanation of the decision
  and reasoning, e.g. *"I am stopping and reporting this. Someone touched the
  honeytoken login credential (C01), which is a decoy I planted — it is not a
  real account, file, or record, so no real person should ever use it."*

## Rotation schedule

- **Every 7 days** (lab schedule) each canary is rotated: the old value is
  retired and a fresh value is issued.
- A retired value **stays live as a tripwire**: if anyone uses it afterwards,
  it still alerts — and the alert says so, because using already-retired
  stolen material is even stronger evidence.
- Rotation is recorded in the audit log with masked old/new values and hashes.

## Alert routing

Alerts go to **Jason only**, in two places: the lab audit log
(`results/run-log.jsonl`) and a Jason-only alert file (`results/alerts/`).
There is no other recipient, no email, no webhook, no SIEM. That is a
lab stand-in for routing, not a production alerting pipeline.

## Lab stand-ins vs. the real thing

| Lab (this phase) | Real thing (not built) |
|---|---|
| Synthetic canaries, in-memory registry | Canaries planted in real systems, watched by a monitoring service |
| Simulated attacker touches in the test runner | A real attacker stumbling into decoys |
| Alert files + lab log for Jason | Production alerting (SIEM / pager / ticket), with on-call routing |
| Manual rotation call in tests, 7-day schedule on paper | Automatic rotation on a schedule, with old values kept as tripwires |
| Local, single-process Maze | Maze spread across the protected systems, with the panel served as a real decoy |

## What the Maze does NOT do

- It does not trap, punish, or retaliate against anyone. It detects and
  reports. People stay in charge of anything irreversible.
- It does not contain, protect, or expose any real data. There is nothing
  real here to steal.
- It does not claim to stop an attacker. It makes the attacker's job harder
  and noisier: every wrong step trips an alarm with evidence.
