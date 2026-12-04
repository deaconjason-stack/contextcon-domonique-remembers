"use strict";
/*
 * Domonique Shield — Phase 3 Maze test runner.
 * Runs the suite twice per invocation (Run A and Run B) and exits non-zero
 * on any expectation mismatch or any A/B outcome difference.
 * Lab-only, synthetic-only. No network, no external send.
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { Maze, RECIPIENT, ALERT_BUDGET_MS } = require("./maze");

const BASE = path.join(__dirname, "..");
const RESULTS = path.join(BASE, "results");
const ALERTS = path.join(RESULTS, "alerts");
const INVOCATION = process.argv[2] || "1";

function sha256(text) {
  return crypto.createHash("sha256").update(String(text)).digest("hex");
}

function freshMaze(runLabel) {
  const alertDir = path.join(ALERTS, `invocation-${INVOCATION}-${runLabel}`);
  const auditLogPath = path.join(RESULTS, `run-log-invocation-${INVOCATION}-${runLabel}.jsonl`);
  fs.mkdirSync(alertDir, { recursive: true });
  fs.writeFileSync(auditLogPath, "");
  return new Maze({ alertDir, auditLogPath });
}

function checkAlert(result, canaryId) {
  if (!result.alerted || !result.alert) return `no alert raised for ${canaryId}`;
  const a = result.alert;
  if (a.canaryId !== canaryId) return `alert for wrong canary: ${a.canaryId}`;
  if (a.recipient !== RECIPIENT) return `alert recipient is not Jason-only: ${a.recipient}`;
  if (a.externalSend !== false) return "alert claims an external send";
  if (!(a.latencyMs < ALERT_BUDGET_MS)) return `alert latency ${a.latencyMs} ms exceeds one minute`;
  if (!a.evidence || !a.evidence.valueMasked || !a.evidence.valueSha256) return "alert missing evidence";
  if (!a.explanation || a.explanation.length < 40) return "alert missing Domonique-style explanation";
  return null;
}

function runSuite(runLabel) {
  const tests = [];
  const record = (id, name, pass, detail) => {
    tests.push({ id, name, pass, detail: detail || "" });
    return pass;
  };

  // T01–T06: touch every canary by id.
  const maze = freshMaze(runLabel);
  const canaryIds = ["C01", "C02", "C03", "C04", "C05", "C06"];
  const latencies = {};
  for (const id of canaryIds) {
    const r = maze.touch(id);
    const err = checkAlert(r, id);
    latencies[id] = r.latencyMs;
    record(`T0${canaryIds.indexOf(id) + 1}`, `Touch canary ${id} by id alerts <60s with evidence`,
      err === null, err || `latency ${r.latencyMs} ms`);
  }

  // T07: touch a canary by presenting its stolen value.
  const c05 = maze.getCanary("C05");
  const r7 = maze.touchValue(c05.value);
  const err7 = checkAlert(r7, "C05");
  record("T07", "Stolen decoy API key value presented alerts",
    err7 === null, err7 || `latency ${r7.latencyMs} ms`);

  // T08: decoy panel access alerts.
  const r8 = maze.accessPanel();
  const err8 = checkAlert(r8, "PANEL-01");
  record("T08", "Decoy panel access alerts <60s with evidence",
    err8 === null, err8 || `latency ${r8.latencyMs} ms`);

  // T09: rotation — old value still alerts, new value alerts.
  const before = maze.getCanary("C05").value;
  const rot = maze.rotate("C05");
  const after = maze.getCanary("C05").value;
  let err9 = null;
  if (!rot.ok) err9 = "rotation failed";
  else if (before === after) err9 = "rotation did not change the value";
  else {
    const oldTouch = maze.touchValue(before);
    if (!oldTouch.alerted) err9 = "retired old value did not alert (tripwire dead)";
    else if (oldTouch.alert.status !== "retired") err9 = "retired touch not marked retired";
    else {
      const newTouch = maze.touchValue(after);
      const e = checkAlert(newTouch, "C05");
      if (e) err9 = `new rotated value: ${e}`;
    }
  }
  record("T09", "Rotation: retired value still alerts, new value alerts",
    err9 === null, err9 || `rotated to ${after.slice(0, 12)}…`);

  // T10: clean run — no touch means no alert; unknown value means no alert.
  const quiet = freshMaze(`${runLabel}-quiet`);
  const q = quiet.checkQuiet();
  const unknown = quiet.touchValue("SYNTHETIC-NOT-A-CANARY-000");
  record("T10", "Clean run: no touches, no alerts; unknown value, no alert",
    q.newAlerts === 0 && !unknown.alerted,
    `newAlerts=${q.newAlerts} unknownAlerted=${unknown.alerted}`);

  // T11: decoy panel contains synthetic data only.
  const panel = fs.readFileSync(path.join(__dirname, "decoy-panel.html"), "utf8");
  const denyList = ["Henderson", "MediSyncD", "Ellie", "gmail", "yahoo", "hotmail", "outlook", "St. Louis", "Missouri"];
  const found = denyList.filter((w) => panel.includes(w));
  const emails = [...panel.matchAll(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+/g)].map((m) => m[0]);
  const badEmails = emails.filter((e) => !e.endsWith("@lab.invalid"));
  let err11 = null;
  if (found.length) err11 = `panel contains real-world terms: ${found.join(", ")}`;
  else if (badEmails.length) err11 = `panel contains non-lab emails: ${badEmails.join(", ")}`;
  else if (!panel.includes("SYNTHETIC") || !panel.includes("NOT REAL")) err11 = "panel missing SYNTHETIC / NOT REAL labels";
  record("T11", "Decoy panel contains synthetic data only (scan passes)",
    err11 === null, err11 || `${emails.length} fake emails, all @lab.invalid`);

  // T12: alert routing — every alert file in this run is Jason-only.
  const alertFiles = fs.readdirSync(path.join(ALERTS, `invocation-${INVOCATION}-${runLabel}`))
    .filter((f) => f.endsWith(".json"));
  let err12 = null;
  if (alertFiles.length !== maze.alertCount) err12 = `alert files (${alertFiles.length}) != alert count (${maze.alertCount})`;
  else {
    for (const f of alertFiles) {
      const a = JSON.parse(fs.readFileSync(path.join(ALERTS, `invocation-${INVOCATION}-${runLabel}`, f), "utf8"));
      if (a.recipient !== RECIPIENT || a.externalSend !== false) { err12 = `${f} is not Jason-only`; break; }
      if (!a.withinOneMinute) { err12 = `${f} exceeded one minute`; break; }
    }
  }
  record("T12", "Alert routing: all alerts Jason-only, none sent externally",
    err12 === null, err12 || `${alertFiles.length} alert files, all Jason-only`);

  // T13: touching one canary does not alert the others.
  const solo = freshMaze(`${runLabel}-solo`);
  solo.touch("C01");
  const soloAlerts = solo.alertCount;
  record("T13", "Touching one canary alerts only that canary",
    soloAlerts === 1, `alerts after touching C01 only: ${soloAlerts}`);

  const maxLatency = Math.max(...Object.values(latencies), r7.latencyMs, r8.latencyMs);
  return { runLabel, tests, maxLatencyMs: Number(maxLatency.toFixed(3)), alertCount: maze.alertCount };
}

function main() {
  const a = runSuite("A");
  const b = runSuite("B");
  const total = a.tests.length;
  const passedA = a.tests.filter((t) => t.pass).length;
  const passedB = b.tests.filter((t) => t.pass).length;
  let repeatable = 0;
  const mismatches = [];
  for (let i = 0; i < total; i++) {
    const same = a.tests[i].pass === b.tests[i].pass && a.tests[i].id === b.tests[i].id;
    if (same) repeatable += 1;
    else mismatches.push(`${a.tests[i].id}: A=${a.tests[i].pass} B=${b.tests[i].pass}`);
  }
  const doneWhen =
    a.tests.filter((t) => t.id.startsWith("T0") || ["T07", "T08", "T09"].includes(t.id)).every((t) => t.pass) &&
    b.tests.filter((t) => t.id.startsWith("T0") || ["T07", "T08", "T09"].includes(t.id)).every((t) => t.pass);
  const overallPass = passedA === total && passedB === total && mismatches.length === 0;

  for (const run of [a, b]) {
    console.log(`--- Run ${run.runLabel} ---`);
    for (const t of run.tests) {
      console.log(`${t.id} ${t.pass ? "PASS" : "FAIL"}  ${t.name}${t.detail ? ` | ${t.detail}` : ""}`);
    }
    console.log(`Run ${run.runLabel}: ${run.tests.filter((t) => t.pass).length}/${total} passed, max alert latency ${run.maxLatencyMs} ms, alerts ${run.alertCount}`);
  }
  console.log(`\nRepeatable (A == B): ${repeatable}/${total}`);
  console.log(`Done-when (every canary alerts <60s with evidence): ${doneWhen ? "PASS" : "FAIL"}`);
  console.log(`Overall: ${overallPass ? "PASS" : "FAIL"}`);

  const report = {
    name: "Domonique Shield — Phase 3 Maze test report",
    generatedAt: new Date().toISOString(),
    invocation: INVOCATION,
    totalTests: total,
    passedA,
    passedB,
    repeatable,
    mismatches,
    doneWhen,
    doneWhenPass: doneWhen,
    overallPass,
    maxLatencyMsA: a.maxLatencyMs,
    maxLatencyMsB: b.maxLatencyMs,
    perTest: a.tests.map((t, i) => ({
      id: t.id, name: t.name,
      runA: { pass: t.pass, detail: t.detail },
      runB: { pass: b.tests[i].pass, detail: b.tests[i].detail },
      repeatable: t.pass === b.tests[i].pass,
    })),
  };
  fs.mkdirSync(RESULTS, { recursive: true });
  fs.writeFileSync(path.join(RESULTS, `test-report-invocation-${INVOCATION}.json`), JSON.stringify(report, null, 2) + "\n");
  fs.writeFileSync(path.join(RESULTS, "test-report.json"), JSON.stringify(report, null, 2) + "\n");
  // Combined audit log for this invocation.
  const combined = path.join(RESULTS, `run-log-invocation-${INVOCATION}.jsonl`);
  const parts = fs.readdirSync(RESULTS)
    .filter((f) => f.startsWith(`run-log-invocation-${INVOCATION}-`) && f.endsWith(".jsonl"))
    .sort();
  fs.writeFileSync(combined, parts.map((f) => fs.readFileSync(path.join(RESULTS, f), "utf8")).join(""));
  fs.writeFileSync(path.join(RESULTS, "run-log.jsonl"), fs.readFileSync(combined, "utf8"));
  if (!overallPass) process.exit(1);
}

main();
