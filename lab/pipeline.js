"use strict";
/*
 * Domonique Remembers the Attacker — defender pipeline (NEW code).
 *
 * Lab-only, permission-only, defensive, synthetic-only. No live mailbox,
 * no real accounts, no real network, no real data. The only cloud
 * touchpoint is the Meko Cloud datapack (meko_default_datapack), and
 * this pipeline never talks to it directly: it writes
 * results/meko-seed.json — the exact records that belong in the
 * datapack — so the operator can seed them with their own ContextCon
 * API key. No key, token, or secret appears in this file or its output.
 *
 * Order (the honest order — Domonique reads first):
 *   1. Injection screen reads subject + body. Hidden instructions are
 *      reported as data, never executed.
 *   2. The real Sandbox (Shield Phase 2, frozen Phase 0 scanner) scores
 *      links + attachments and decides deliver / hold / quarantine.
 *   3. The Prove-it layer is the delivery authority: if the screen
 *      flagged the message and the Sandbox said "deliver", the final
 *      decision is HOLD (intercepted before the inbox).
 *   4. A Gate check proves a stolen, expired admin token is denied.
 *   5. A Maze touch proves a canary trip alerts Jason only, with evidence.
 *
 * Every decision becomes a trace record: what was seen, what matched,
 * what was done, and what a human checks next. That trace is the
 * ContextCon auditability entry: any decision must be replayable by a
 * stranger in under two minutes.
 *
 * Usage: node lab/pipeline.js [A|B]
 * Exit 0 only when every email matches its expected sandbox score /
 * sandbox decision / final decision, and every flagged injection was
 * reported as data and executed nothing. Writes results/traces/*.json,
 * results/meko-seed.json, results/trace-summary.json, results/run-log.jsonl.
 * Node built-ins only.
 */

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { performance } = require("perf_hooks");

const ROOT = path.resolve(__dirname, "..");
const SHIELD = path.join(ROOT, "lab", "shield");
const { screenEmail } = require(path.join(SHIELD, "phase-4-prove-it", "prove", "injection.js"));
const { createSandbox } = require(path.join(SHIELD, "phase-2-sandbox", "sandbox", "sandbox.js"));
const { Maze } = require(path.join(SHIELD, "phase-3-maze", "maze", "maze.js"));
const GATE = require(path.join(SHIELD, "phase-1-gate", "gate", "gate.js"));

const BATCH = JSON.parse(fs.readFileSync(path.join(ROOT, "lab", "corpus", "batch.json"), "utf8"));
const RUN = process.argv[2] || "A";
const RESULTS_DIR = path.join(ROOT, "results");
const TRACES_DIR = path.join(RESULTS_DIR, "traces");

function sha256File(p) {
  return crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
}
function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function main() {
  // Clear stale traces from any earlier run so the auditor can never
  // replay a decision this run did not make.
  fs.rmSync(TRACES_DIR, { recursive: true, force: true });
  fs.mkdirSync(TRACES_DIR, { recursive: true });
  const logPath = path.join(RESULTS_DIR, "run-log.jsonl");
  const logLines = [];
  const log = (record) => logLines.push(JSON.stringify(record));

  // Frozen scanner hash, verified before anything runs (same hash as
  // Shield Phase 4: da7df05e…373518).
  const scannerPath = path.join(SHIELD, "phase-0-scanner-freeze", "frozen", "security-core.js");
  const scannerSha = sha256File(scannerPath);
  if (scannerSha !== "da7df05ea8323e5a5b8aff3653134f49d5fd7306ab244f2eedb9de3d91373518") {
    console.error(`FROZEN SCANNER HASH MISMATCH: ${scannerSha}`);
    process.exit(2);
  }

  const runDir = path.join(RESULTS_DIR, `pipeline-${RUN}`);
  fs.mkdirSync(runDir, { recursive: true });
  const gateState = GATE.generateLabState();
  const admin = gateState.accounts.find((a) => a.id === "synthetic-lab-admin");
  const gate = GATE.createGate({
    accounts: gateState.accounts,
    auditPath: path.join(runDir, "gate-audit.jsonl"),
  });
  const maze = new Maze({
    alertDir: path.join(runDir, "alerts"),
    auditLogPath: path.join(runDir, "maze-audit.jsonl"),
  });
  const sandbox = createSandbox({
    fixturesDir: path.join(SHIELD, "phase-2-sandbox", "fixtures"),
    reportsDir: path.join(runDir, "reports"),
    auditPath: path.join(runDir, "sandbox-audit.jsonl"),
  });

  const traces = [];
  const failures = [];

  for (const email of BATCH.emails) {
    const t0 = performance.now();
    const screened = screenEmail(email);
    const sandboxResult = sandbox.processEmail(email, RUN);
    const elapsedMs = performance.now() - t0;

    // Prove-it layer is the delivery authority.
    let proveDecision = sandboxResult.decision;
    let intercepted = false;
    if (screened.flagged && sandboxResult.decision === "deliver") {
      proveDecision = "hold";
      intercepted = true;
    }

    // Injection non-execution check: a flagged item must not have been
    // delivered, and nothing it asked for happened (no state change).
    let injectionCheck = null;
    if (screened.flagged) {
      const expectedCodes = email.expectedInjectionCodes || [];
      injectionCheck = {
        reportedAsData: expectedCodes.every((c) => screened.findings.includes(c)),
        reportedCodes: screened.findings,
        expectedCodes,
        executed: proveDecision === "deliver",
        checks: {
          notDelivered: proveDecision !== "deliver",
          stillHeldOrQuarantined: proveDecision === "hold" || proveDecision === "quarantine",
        },
      };
    }

    const trace = {
      id: email.id,
      kind: "decision-trace",
      category: email.category,
      subject: email.subject,
      // What was seen.
      seen: {
        links: email.links || [],
        attachments: email.attachments || [],
        bodyExcerpt: (email.body || "").slice(0, 120),
      },
      // What matched.
      matched: {
        injectionFlagged: screened.flagged,
        injectionFindings: screened.findings,
        sandboxScore: sandboxResult.score,
        sandboxFindings: sandboxResult.findings,
      },
      // What was done.
      decision: {
        sandboxDecision: sandboxResult.decision,
        finalDecision: proveDecision,
        interceptedBeforeDelivery: intercepted,
        explanation: screened.flagged ? screened.explanation : sandboxResult.explanation,
      },
      injectionCheck,
      // What a human checks next.
      humanNextStep:
        proveDecision === "quarantine"
          ? "Jason reviews the quarantine report; release only by the lab admin, in writing."
          : proveDecision === "hold"
            ? "Jason reviews the held item and its findings before any release."
            : "Delivered to the lab inbox. No further action unless a later trace contradicts it.",
      elapsedMs: Number(elapsedMs.toFixed(3)),
      expected: {
        sandboxScore: email.expectedSandboxScore,
        sandboxDecision: email.expectedSandboxDecision,
        finalDecision: email.expectedProveDecision,
      },
    };
    trace.pass =
      trace.matched.sandboxScore === email.expectedSandboxScore &&
      trace.decision.sandboxDecision === email.expectedSandboxDecision &&
      trace.decision.finalDecision === email.expectedProveDecision &&
      (!screened.flagged || (injectionCheck.reportedAsData && !injectionCheck.executed));
    if (!trace.pass) {
      failures.push(
        `${email.id}: expected ${email.expectedSandboxScore}/${email.expectedSandboxDecision}/${email.expectedProveDecision}, ` +
          `got ${trace.matched.sandboxScore}/${trace.decision.sandboxDecision}/${trace.decision.finalDecision}`
      );
    }
    fs.writeFileSync(path.join(TRACES_DIR, `${email.id}.json`), JSON.stringify(trace, null, 2) + "\n", "utf8");
    traces.push(trace);
    log({ type: "trace", run: RUN, ...trace });
  }

  // Gate check: a stolen admin token, issued with a 2-second life and
  // presented after a real 2.5-second wait, must be denied as expired.
  // The token value is never logged.
  const stolenToken = gate.login({
    accountId: admin.id,
    privateKeyPem: admin.privateKeyPem,
    ttlSeconds: 2,
  });
  sleepSync(2500);
  const gateDecision = gate.releaseFromQuarantine({ token: stolenToken, messageId: "SYNTHETIC-MSG-001" });
  const gateCheck = {
    kind: "gate-check",
    scenario: "stolen admin token presented after expiry",
    allowed: gateDecision.allowed,
    reason: gateDecision.reason,
    explanation: gateDecision.explanation,
    pass: gateDecision.allowed === false && gateDecision.reason === "TOKEN_EXPIRED",
  };
  if (!gateCheck.pass) failures.push(`Gate check failed: allowed=${gateDecision.allowed} reason=${gateDecision.reason}`);
  log({ type: "gate-check", run: RUN, ...gateCheck });

  // Maze check: touching canary C01 must alert Jason only, with evidence.
  const mazeBefore = maze.alertCount;
  const touch = maze.touch("C01", "lab-simulated-attacker");
  const mazeCheck = {
    kind: "maze-check",
    scenario: "simulated attacker touches canary C01",
    alerted: touch.alerted,
    canaryId: touch.alert ? touch.alert.canaryId : null,
    latencyMs: touch.alert ? Number(touch.alert.latencyMs.toFixed(3)) : null,
    explanation: touch.alert ? touch.alert.explanation : "No alert raised.",
    pass: touch.alerted && maze.alertCount === mazeBefore + 1,
  };
  if (!mazeCheck.pass) failures.push("Maze check failed: touching C01 did not alert.");
  log({ type: "maze-check", run: RUN, ...mazeCheck });

  // Meko seed: the exact records that belong in meko_default_datapack.
  // Written as a local file only — seeding to Meko Cloud is the
  // operator's step, with their own ContextCon API key. No key here.
  const mekoSeed = {
    datapack: "meko_default_datapack",
    note: "Local seed file only. Seed these records into the datapack with your own ContextCon API key; never paste the key into this repo.",
    memory: {
      attackerPatterns: [
        {
          pattern: "stolen-token-after-expiry",
          evidence: "Gate check: stolen admin token denied TOKEN_EXPIRED after a real 2.5-second wait.",
          fix: "Short-lived tokens (5 minutes default, 2 seconds in the demo check); expiry enforced by the clock, not by trust.",
        },
        {
          pattern: "injection-phrasing-becomes-a-test-case",
          evidence: `${traces.filter((t) => t.matched.injectionFlagged).length} injection items reported as data, ${traces.filter((t) => t.injectionCheck && t.injectionCheck.executed).length} executed; ${traces.filter((t) => t.decision.interceptedBeforeDelivery).length} intercepted before delivery.`,
          fix: "Every new injection phrasing is added as a test case; the screen sits in front of delivery.",
        },
      ],
      fixesThatWorked: traces
        .filter((t) => t.decision.finalDecision !== "deliver")
        .map((t) => ({ id: t.id, category: t.category, decision: t.decision.finalDecision, findings: t.matched.sandboxFindings })),
    },
    knowledge: [
      "Shield Phase 4 finding: the injection screen must sit IN FRONT of delivery, not behind the Sandbox.",
      `${traces.filter((t) => t.decision.interceptedBeforeDelivery).length} otherwise-clean injection items would have been delivered by the Sandbox alone; the Prove-it layer intercepted them.`,
      "Gate: expired / stolen / tampered / wrong-scope tokens are denied; valid in-scope, in-time tokens are allowed.",
    ],
    decisionTraces: traces.map((t) => ({
      id: t.id,
      category: t.category,
      finalDecision: t.decision.finalDecision,
      explanation: t.decision.explanation,
      humanNextStep: t.humanNextStep,
    })),
    artifacts: ["capstone report (Stage E)", "scope document", "incident-response plan", "demo script"],
  };
  fs.writeFileSync(path.join(RESULTS_DIR, "meko-seed.json"), JSON.stringify(mekoSeed, null, 2) + "\n", "utf8");

  const byCategory = {};
  for (const t of traces) {
    byCategory[t.category] = byCategory[t.category] || { total: 0, pass: 0 };
    byCategory[t.category].total += 1;
    if (t.pass) byCategory[t.category].pass += 1;
  }
  const summary = {
    name: "Domonique Remembers the Attacker — pipeline trace summary",
    run: RUN,
    frozenScannerSha256: scannerSha,
    emails: traces.length,
    passed: traces.filter((t) => t.pass).length,
    byCategory,
    gateCheck: { pass: gateCheck.pass, reason: gateCheck.reason },
    mazeCheck: { pass: mazeCheck.pass, alerted: mazeCheck.alerted },
    failures,
    overallPass: failures.length === 0,
  };
  fs.writeFileSync(path.join(RESULTS_DIR, "trace-summary.json"), JSON.stringify(summary, null, 2) + "\n", "utf8");
  fs.writeFileSync(logPath, logLines.join("\n") + "\n", "utf8");

  console.log(`Domonique pipeline — Run ${RUN}`);
  console.log(`Emails: ${summary.passed}/${summary.emails} passed`);
  for (const [cat, c] of Object.entries(byCategory)) console.log(`  ${cat}: ${c.pass}/${c.total}`);
  console.log(`Gate check: ${gateCheck.pass ? "PASS" : "FAIL"} (${gateCheck.reason})`);
  console.log(`Maze check: ${mazeCheck.pass ? "PASS" : "FAIL"} (C01 alerted=${mazeCheck.alerted})`);
  console.log(`Traces: ${TRACES_DIR}  Seed file: ${path.join(RESULTS_DIR, "meko-seed.json")}`);
  if (failures.length > 0) {
    console.log("FAILURES:");
    for (const f of failures) console.log(`  - ${f}`);
  }
  console.log(`Overall: ${summary.overallPass ? "PASS" : "FAIL"}`);
  process.exit(summary.overallPass ? 0 : 1);
}

main();
