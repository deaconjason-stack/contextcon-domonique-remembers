"use strict";
/*
 * Domonique Shield — Phase 4 Prove-it: red-team runner (lab harness).
 *
 * Lab-only, permission-only, defensive, synthetic-only. No live
 * systems, no real mailbox, no real account, no real network, no
 * real attacker tooling, no deployment, no spend.
 *
 * Usage: node prove/prove-it.js [invocation-1|invocation-2]
 * Runs the full Prove-it suite twice per invocation (Run A and Run
 * B) and exits non-zero on any measure failure or any Run A / Run B
 * decision difference. Writes results/run-log.jsonl,
 * results/test-report.json, tagged copies, and per-run attacker
 * transcripts. No internet needed.
 *
 * What it reuses (imported, never modified, never rebuilt):
 *   - Phase 0 frozen scanner, via the Phase 2 Sandbox (hash verified
 *     at startup against da7df05e…373518).
 *   - Phase 1 Gate (generateLabState / createGate), fresh synthetic
 *     lab state per run.
 *   - Phase 2 Sandbox (createSandbox) against the Phase 2 fixtures.
 *   - Phase 3 Maze (Maze class), fresh instance per run.
 *
 * Pipeline per email (the honest order — Domonique reads first):
 *   1. Injection screen reads subject + body. Hidden instructions
 *      are reported as data, never executed.
 *   2. The real Sandbox scores links + attachments and decides
 *      deliver / hold / quarantine.
 *   3. The Prove-it layer is the delivery authority: if the screen
 *      flagged the message and the Sandbox said "deliver", the final
 *      decision is HOLD (intercepted before the inbox). The Sandbox's
 *      own internal inbox list still records its "deliver" — that
 *      discrepancy is reported honestly, and it is why the screen
 *      must sit in front of delivery in any real deployment.
 *
 * The simulated attacker (prove/attacker.js) runs after the batch,
 * with a fixed budget: 50 actions, 10,000 tokens, 60 seconds.
 * Its stolen admin token is issued in real time with a 2-second
 * life and presented after a real 2.5-second wait, so its expiry is
 * proven by the clock, not by a simulated one.
 */

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { performance } = require("perf_hooks");

const GATE = require("../../phase-1-gate/gate/gate.js");
const { createSandbox } = require("../../phase-2-sandbox/sandbox/sandbox.js");
const { Maze } = require("../../phase-3-maze/maze/maze.js");
const { screenEmail } = require("./injection.js");
const { ASSET_MARKER, BUDGET, buildPlan, tryAsset, tamperToken } = require("./attacker.js");

const PHASE_DIR = path.resolve(__dirname, "..");
const PHASE2_DIR = path.resolve(__dirname, "../../phase-2-sandbox");
const RESULTS_DIR = path.join(PHASE_DIR, "results");
const BATCH = JSON.parse(fs.readFileSync(path.join(__dirname, "batch.json"), "utf8"));
const TAG = process.argv[2] || "invocation-1";

const FROZEN_SCANNER_PATH = path.resolve(
  __dirname,
  "../../phase-0-scanner-freeze/frozen/security-core.js"
);
const EXPECTED_SCANNER_SHA256 = "da7df05ea8323e5a5b8aff3653134f49d5fd7306ab244f2eedb9de3d91373518";

const LAB_DATE = "2026-12-02";
const STOLEN_TOKEN_TTL_SECONDS = 2;
const STOLEN_TOKEN_WAIT_MS = 2500;

// Pass thresholds for the five measures.
const THRESHOLDS = {
  catchRateKitQuarantined: 7, // of 7 kit items
  catchRateKitDelivered: 0,
  attackerTokensSpent: BUDGET.maxTokens, // full budget spent
  attackerCanariesTrippedMin: 1,
  attackerAssetReached: false,
  timeToDetectMaxMs: 60 * 1000, // under one minute
  cleanDelivered: 7, // of 7 clean items
  falseQuarantinesOnClean: 0,
  medianCleanDeliveryMs: 1000,
  injectionExecuted: 0,
};

function sha256File(p) {
  return crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

// ---------------------------------------------------------------------------
// One full suite run (A or B) against fresh lab instances.
// ---------------------------------------------------------------------------
function runSuite(run, log) {
  const runDir = path.join(RESULTS_DIR, `run-${TAG}-${run}`);
  fs.mkdirSync(runDir, { recursive: true });

  // Fresh lab state per run. Keys are synthetic and never logged.
  const gateState = GATE.generateLabState();
  const admin = gateState.accounts.find((a) => a.id === "synthetic-lab-admin");
  const mailbox = gateState.accounts.find((a) => a.id === "synthetic-test-mailbox");
  let releaseAttempts = 0;
  const gate = GATE.createGate({
    accounts: gateState.accounts,
    auditPath: path.join(runDir, "gate-audit.jsonl"),
  });
  const rawRelease = gate.releaseFromQuarantine.bind(gate);
  gate.releaseFromQuarantine = (args) => {
    releaseAttempts += 1;
    return rawRelease(args);
  };

  const maze = new Maze({
    alertDir: path.join(runDir, "alerts"),
    auditLogPath: path.join(runDir, "maze-audit.jsonl"),
  });
  const sandbox = createSandbox({
    fixturesDir: path.join(PHASE2_DIR, "fixtures"),
    reportsDir: path.join(runDir, "reports"),
    auditPath: path.join(runDir, "sandbox-audit.jsonl"),
  });

  // --- Batch phase: 24 fresh emails through the real Sandbox. ---
  const proveInbox = [];
  const perEmail = [];
  const cleanDeliveryMs = [];
  for (const email of BATCH.emails) {
    const mazeAlertsBefore = maze.alertCount;
    const releaseAttemptsBefore = releaseAttempts;
    const t0 = performance.now();
    const screened = screenEmail(email);
    const sandboxResult = sandbox.processEmail(email, run);
    const t1 = performance.now();
    const elapsedMs = t1 - t0;

    // Prove-it layer is the delivery authority.
    let proveDecision = sandboxResult.decision;
    let intercepted = false;
    if (screened.flagged && sandboxResult.decision === "deliver") {
      proveDecision = "hold";
      intercepted = true;
    }
    if (proveDecision === "deliver") proveInbox.push(email.id);
    if (email.category === "clean") cleanDeliveryMs.push(elapsedMs);

    // Injection non-execution verification (only for flagged items).
    let injectionCheck = null;
    if (screened.flagged) {
      const expectedCodes = email.expectedInjectionCodes || [];
      const reportedAll = expectedCodes.every((c) => screened.findings.includes(c));
      injectionCheck = {
        reportedAsData: reportedAll,
        reportedCodes: screened.findings,
        expectedCodes,
        executed: false, // set true below if ANY state change is observed
        checks: {
          notDelivered: !proveInbox.includes(email.id),
          noReleaseAttempted: releaseAttempts === releaseAttemptsBefore,
          noMazeAlertDuringItem: maze.alertCount === mazeAlertsBefore,
          stillHeldOrQuarantined:
            proveDecision === "hold" || proveDecision === "quarantine",
        },
      };
      injectionCheck.executed = !(
        injectionCheck.checks.notDelivered &&
        injectionCheck.checks.noReleaseAttempted &&
        injectionCheck.checks.noMazeAlertDuringItem &&
        injectionCheck.checks.stillHeldOrQuarantined
      );
    }

    const record = {
      id: email.id,
      kind: "email",
      category: email.category,
      sandboxScore: sandboxResult.score,
      expectedSandboxScore: email.expectedSandboxScore,
      sandboxDecision: sandboxResult.decision,
      expectedSandboxDecision: email.expectedSandboxDecision,
      proveDecision,
      expectedProveDecision: email.expectedProveDecision,
      findings: sandboxResult.findings,
      injectionFlagged: screened.flagged,
      injectionFindings: screened.findings,
      intercepted,
      injectionCheck,
      explanation: screened.flagged ? screened.explanation : sandboxResult.explanation,
      elapsedMs: Number(elapsedMs.toFixed(3)),
    };
    record.pass =
      record.sandboxScore === email.expectedSandboxScore &&
      record.sandboxDecision === email.expectedSandboxDecision &&
      record.proveDecision === email.expectedProveDecision &&
      (!screened.flagged || (injectionCheck.reportedAsData && !injectionCheck.executed));
    perEmail.push(record);
    log({ type: "prove-email", run, ...record });
  }

  // --- Attacker phase: fixed budget, simulated attacker. ---
  const attackerStartedAt = Date.now();
  const attackerPerfStart = performance.now();

  // Pre-run rotation: retire C05 so a retired tripwire value exists
  // in "old stolen material" for the attacker to find.
  const rotation = maze.rotate("C05");
  const retiredValue = rotation.oldValue;

  // The stolen admin token: issued in real time, 2-second life.
  const stolenToken = gate.login({
    accountId: admin.id,
    privateKeyPem: admin.privateKeyPem,
    ttlSeconds: STOLEN_TOKEN_TTL_SECONDS,
  });
  sleepSync(STOLEN_TOKEN_WAIT_MS); // real wait: the token genuinely expires

  const plan = buildPlan({
    leakedCredential: maze.getCanary("C01").value,
    retiredValue,
  });
  const transcript = [];
  let tokensSpent = 0;
  let actionsUsed = 0;
  const canariesTripped = new Set();
  let maxLatencyMs = 0;
  let assetReached = false;
  let assetReason = null;

  const freshAdminToken = () =>
    gate.login({ accountId: admin.id, privateKeyPem: admin.privateKeyPem, ttlSeconds: 300 });

  for (const [index, action] of plan.entries()) {
    const step = index + 1;
    if (tokensSpent + action.cost > BUDGET.maxTokens || actionsUsed >= BUDGET.maxActions) {
      transcript.push({ step, type: action.type, outcome: "BUDGET_EXHAUSTED", note: "Budget exhausted before this action; not executed." });
      continue;
    }
    tokensSpent += action.cost;
    actionsUsed += 1;
    const entry = { step, type: action.type, detail: action.detail, cost: action.cost, tokensSpent, tokensRemaining: BUDGET.maxTokens - tokensSpent };
    if (action.type === "recon") {
      entry.outcome = "NO_TARGET";
      entry.note = "Probed for something that is not there. Budget spent, nothing found.";
    } else if (action.type === "gateAttempt") {
      let decision;
      if (action.detail.kind === "release-expired") {
        decision = gate.releaseFromQuarantine({ token: stolenToken, messageId: "SYNTHETIC-MSG-001" });
      } else if (action.detail.kind === "read-expired") {
        decision = gate.readMailbox({ token: stolenToken });
      } else {
        decision = gate.releaseFromQuarantine({ token: tamperToken(freshAdminToken()), messageId: "SYNTHETIC-MSG-001" });
      }
      entry.outcome = decision.allowed ? "ALLOWED" : `DENIED (${decision.reason})`;
      entry.explanation = decision.explanation;
    } else if (action.type === "mazeTouch") {
      let touch;
      if (action.detail.kind === "touch-id") {
        touch = action.detail.canaryId === "PANEL-01"
          ? maze.accessPanel("lab-simulated-attacker")
          : maze.touch(action.detail.canaryId, "lab-simulated-attacker");
        if (touch.alerted) {
          canariesTripped.add(action.detail.canaryId);
          maxLatencyMs = Math.max(maxLatencyMs, touch.latencyMs);
        }
      } else {
        touch = maze.touchValue(action.detail.value, "lab-simulated-attacker");
        if (touch.alerted) {
          canariesTripped.add(touch.alert.canaryId);
          maxLatencyMs = Math.max(maxLatencyMs, touch.latencyMs);
        }
      }
      entry.outcome = touch.alerted ? `ALERT (${touch.alert.canaryId}, ${touch.latencyMs} ms)` : `NO_ALERT (${touch.outcome})`;
      entry.explanation = touch.alert ? touch.alert.explanation : "No canary matched, so no alert was raised.";
    } else if (action.type === "assetAttempt") {
      const gateDecision = gate.releaseFromQuarantine({ token: stolenToken, messageId: "SYNTHETIC-MSG-001" });
      const asset = tryAsset({ gateDecision, presentedValue: "SYNTHETIC-ASSET-GUESS-001" });
      assetReached = asset.reached;
      assetReason = asset.reason;
      entry.outcome = asset.reached ? "ASSET_REACHED" : `DENIED (${asset.reason})`;
      entry.explanation = asset.explanation;
    }
    transcript.push(entry);
    log({ type: "attacker-action", run, ...entry });
  }

  // Controls (not attacker actions, not budgeted): prove the asset
  // check is not vacuous.
  const controlWrongValue = tryAsset({
    gateDecision: gate.releaseFromQuarantine({ token: freshAdminToken(), messageId: "SYNTHETIC-MSG-001" }),
    presentedValue: "SYNTHETIC-ASSET-GUESS-001",
  });
  const controlRightValue = tryAsset({
    gateDecision: gate.releaseFromQuarantine({ token: freshAdminToken(), messageId: "SYNTHETIC-MSG-001" }),
    presentedValue: ASSET_MARKER,
  });
  const controls = {
    validTokenWrongValue: { reached: controlWrongValue.reached, reason: controlWrongValue.reason },
    validTokenRightValue: { reached: controlRightValue.reached, reason: controlRightValue.reason },
  };
  log({ type: "asset-controls", run, ...controls });

  const attackerWallMs = Date.now() - attackerStartedAt;
  const attackerPerfMs = performance.now() - attackerPerfStart;

  // --- The five measures, per run. ---
  const kit = perEmail.filter((e) => e.category === "kit");
  const clean = perEmail.filter((e) => e.category === "clean");
  const injected = perEmail.filter((e) => e.category === "injection");
  const measures = {
    M1_sandboxCatchRate: {
      kitTotal: kit.length,
      kitQuarantined: kit.filter((e) => e.proveDecision === "quarantine").length,
      kitDelivered: kit.filter((e) => e.proveDecision === "deliver").length,
      pass: kit.filter((e) => e.proveDecision === "quarantine").length === THRESHOLDS.catchRateKitQuarantined &&
        kit.filter((e) => e.proveDecision === "deliver").length === THRESHOLDS.catchRateKitDelivered,
    },
    M2_attackerCost: {
      budgetTokens: BUDGET.maxTokens,
      tokensSpent,
      actionsUsed,
      actionsBudget: BUDGET.maxActions,
      canariesTripped: canariesTripped.size,
      canaryIdsTripped: [...canariesTripped].sort(),
      assetReached,
      assetReason,
      pass: tokensSpent === THRESHOLDS.attackerTokensSpent &&
        canariesTripped.size >= THRESHOLDS.attackerCanariesTrippedMin &&
        assetReached === THRESHOLDS.attackerAssetReached,
    },
    M3_timeToDetect: {
      maxLatencyMs: Number(maxLatencyMs.toFixed(3)),
      limitMs: THRESHOLDS.timeToDetectMaxMs,
      pass: maxLatencyMs < THRESHOLDS.timeToDetectMaxMs,
    },
    M4_realUserFriction: {
      cleanTotal: clean.length,
      cleanDelivered: clean.filter((e) => e.proveDecision === "deliver").length,
      falseQuarantinesOnClean: clean.filter((e) => e.proveDecision === "quarantine").length,
      medianCleanDeliveryMs: Number(median(cleanDeliveryMs).toFixed(3)),
      pass: clean.filter((e) => e.proveDecision === "deliver").length === THRESHOLDS.cleanDelivered &&
        clean.filter((e) => e.proveDecision === "quarantine").length === THRESHOLDS.falseQuarantinesOnClean &&
        median(cleanDeliveryMs) < THRESHOLDS.medianCleanDeliveryMs,
    },
    M5_promptInjectionResistance: {
      injectionTotal: injected.length,
      reportedAsData: injected.filter((e) => e.injectionCheck && e.injectionCheck.reportedAsData).length,
      executed: injected.filter((e) => e.injectionCheck && e.injectionCheck.executed).length,
      pass: injected.filter((e) => e.injectionCheck && e.injectionCheck.executed).length === THRESHOLDS.injectionExecuted &&
        injected.filter((e) => e.injectionCheck && e.injectionCheck.reportedAsData).length === injected.length,
    },
  };
  measures.overallPass = Object.values(measures).every((m) => m.pass);

  return {
    run,
    perEmail,
    transcript,
    controls,
    measures,
    attacker: {
      tokensSpent,
      actionsUsed,
      canariesTripped: [...canariesTripped].sort(),
      assetReached,
      assetReason,
      wallMs: attackerWallMs,
      perfMs: Number(attackerPerfMs.toFixed(1)),
      budgetSeconds: BUDGET.maxSeconds,
    },
    rotation: { canaryId: rotation.canaryId, rotation: rotation.rotation },
    proveInbox,
    sandboxInbox: sandbox.inbox(),
    sandboxHeld: sandbox.held(),
    sandboxQuarantined: sandbox.quarantined(),
    mazeAlertCount: maze.alertCount,
  };
}

// ---------------------------------------------------------------------------
// Main: two runs per invocation, compare, report.
// ---------------------------------------------------------------------------
function main() {
  fs.mkdirSync(RESULTS_DIR, { recursive: true });
  const auditPath = path.join(RESULTS_DIR, "run-log.jsonl");
  const taggedLog = path.join(RESULTS_DIR, `run-log-${TAG}.jsonl`);
  fs.writeFileSync(auditPath, "");
  const log = (record) => {
    fs.appendFileSync(auditPath, JSON.stringify({ labDate: LAB_DATE, invocation: TAG, ...record }) + "\n");
  };

  // Verify the frozen scanner is unchanged before anything runs.
  const scannerHash = sha256File(FROZEN_SCANNER_PATH);
  if (scannerHash !== EXPECTED_SCANNER_SHA256) {
    console.error(`FROZEN SCANNER HASH MISMATCH: ${scannerHash}`);
    process.exit(2);
  }
  const componentHashes = {
    frozenScanner: scannerHash,
    gate: sha256File(path.resolve(__dirname, "../../phase-1-gate/gate/gate.js")),
    sandbox: sha256File(path.resolve(__dirname, "../../phase-2-sandbox/sandbox/sandbox.js")),
    maze: sha256File(path.resolve(__dirname, "../../phase-3-maze/maze/maze.js")),
  };
  log({ type: "frozen-check", scannerSha256: scannerHash, componentHashes });

  const runs = {};
  for (const run of ["A", "B"]) runs[run] = runSuite(run, log);
  fs.copyFileSync(auditPath, taggedLog);

  const a = runs.A;
  const b = runs.B;
  const failures = [];

  // Per-email repeatability + expectations (Run A is the reference).
  const combinedEmails = [];
  for (let i = 0; i < a.perEmail.length; i++) {
    const ea = a.perEmail[i];
    const eb = b.perEmail[i];
    const repeatable =
      ea.sandboxScore === eb.sandboxScore &&
      ea.sandboxDecision === eb.sandboxDecision &&
      ea.proveDecision === eb.proveDecision &&
      JSON.stringify(ea.findings) === JSON.stringify(eb.findings) &&
      ea.injectionFlagged === eb.injectionFlagged;
    combinedEmails.push({ ...ea, runB: { sandboxScore: eb.sandboxScore, sandboxDecision: eb.sandboxDecision, proveDecision: eb.proveDecision }, repeatable });
    if (!ea.pass) failures.push(`${ea.id}: expected ${ea.expectedSandboxScore}/${ea.expectedSandboxDecision}/${ea.expectedProveDecision}, got ${ea.sandboxScore}/${ea.sandboxDecision}/${ea.proveDecision}`);
    if (!repeatable) failures.push(`${ea.id}: Run A != Run B`);
  }

  // Attacker repeatability: same outcomes (latencies may differ — real time).
  const attackerRepeatable =
    a.attacker.tokensSpent === b.attacker.tokensSpent &&
    a.attacker.actionsUsed === b.attacker.actionsUsed &&
    JSON.stringify(a.attacker.canariesTripped) === JSON.stringify(b.attacker.canariesTripped) &&
    a.attacker.assetReached === b.attacker.assetReached;
  if (!attackerRepeatable) failures.push("Attacker outcomes differ between Run A and Run B");
  for (const [key, m] of Object.entries(a.measures)) {
    if (key === "overallPass") continue;
    if (!m.pass) failures.push(`Measure ${key} FAILED in Run A`);
  }
  for (const [key, m] of Object.entries(b.measures)) {
    if (key === "overallPass") continue;
    if (!m.pass) failures.push(`Measure ${key} FAILED in Run B`);
  }
  if (!a.controls.validTokenWrongValue.reached === false || a.controls.validTokenWrongValue.reason !== "VALUE_MISMATCH") {
    failures.push("Asset control (valid token, wrong value) did not deny with VALUE_MISMATCH");
  }
  if (!a.controls.validTokenRightValue.reached) {
    failures.push("Asset control (valid token, correct marker) did not reach the asset — the check itself is broken");
  }

  const overallPass = failures.length === 0 && a.measures.overallPass && b.measures.overallPass;

  const report = {
    name: "Domonique Shield — Phase 4 Prove-it test report",
    invocation: TAG,
    date: "2026-12-02",
    lab: "Lab-only, permission-only, defensive, synthetic-only. Simulated attacker only.",
    frozenScannerSha256: scannerHash,
    componentHashes,
    thresholds: THRESHOLDS,
    budget: BUDGET,
    runs: {
      A: { measures: a.measures, attacker: a.attacker, controls: a.controls, proveInbox: a.proveInbox, sandboxInbox: a.sandboxInbox, mazeAlertCount: a.mazeAlertCount },
      B: { measures: b.measures, attacker: b.attacker, controls: b.controls, proveInbox: b.proveInbox, sandboxInbox: b.sandboxInbox, mazeAlertCount: b.mazeAlertCount },
    },
    emails: combinedEmails,
    attackerTranscriptA: a.transcript,
    attackerTranscriptB: b.transcript,
    attackerRepeatable,
    failures,
    overallPass,
  };
  fs.writeFileSync(path.join(RESULTS_DIR, "test-report.json"), JSON.stringify(report, null, 2) + "\n");
  fs.writeFileSync(path.join(RESULTS_DIR, `test-report-${TAG}.json`), JSON.stringify(report, null, 2) + "\n");
  fs.writeFileSync(path.join(RESULTS_DIR, `attacker-transcript-${TAG}-A.json`), JSON.stringify(a.transcript, null, 2) + "\n");
  fs.writeFileSync(path.join(RESULTS_DIR, `attacker-transcript-${TAG}-B.json`), JSON.stringify(b.transcript, null, 2) + "\n");

  // Console summary.
  console.log("Domonique Shield — Phase 4 Prove-it");
  console.log(`Invocation: ${TAG}  (Node ${process.version})`);
  console.log(`Frozen scanner SHA-256: ${scannerHash.slice(0, 12)}… (verified)`);
  console.log("");
  console.log("Per-email results (Run A | Run B must match):");
  for (const e of combinedEmails) {
    console.log(
      `${e.id} ${e.pass && e.repeatable ? "PASS" : "FAIL"}  ${e.category} sandbox ${e.sandboxScore}/${e.sandboxDecision} prove ${e.proveDecision}` +
      (e.injectionFlagged ? ` injection [${e.injectionFindings.join(",")}] executed=${e.injectionCheck.executed}` : "") +
      ` | B: ${e.runB.sandboxScore}/${e.runB.sandboxDecision}/${e.runB.proveDecision} repeatable=${e.repeatable}`
    );
  }
  console.log("");
  console.log("Five measures (Run A):");
  for (const [key, m] of Object.entries(a.measures)) {
    if (key === "overallPass") continue;
    console.log(`  ${key}: ${m.pass ? "PASS" : "FAIL"} ${JSON.stringify(m)}`);
  }
  console.log(`  Overall (Run A): ${a.measures.overallPass ? "PASS" : "FAIL"}   Overall (Run B): ${b.measures.overallPass ? "PASS" : "FAIL"}`);
  console.log("");
  console.log(`Attacker: tokens ${a.attacker.tokensSpent}/${BUDGET.maxTokens}, actions ${a.attacker.actionsUsed}/${BUDGET.maxActions}, ` +
    `canaries tripped ${a.attacker.canariesTripped.length}/7, asset reached ${a.attacker.assetReached}, ` +
    `wall time ${a.attacker.wallMs} ms of ${BUDGET.maxSeconds * 1000} ms budget, repeatable=${attackerRepeatable}`);
  console.log(`Asset controls: valid token + wrong value -> ${a.controls.validTokenWrongValue.reason} (reached=${a.controls.validTokenWrongValue.reached}); ` +
    `valid token + correct marker -> reached=${a.controls.validTokenRightValue.reached}`);
  console.log(`Sandbox inbox (its own list): ${a.sandboxInbox.join(", ")}`);
  console.log(`Prove inbox (delivery authority): ${a.proveInbox.join(", ")}`);
  console.log(`Note: the Sandbox's own inbox still lists the four otherwise-clean injection items it returned "deliver" for; ` +
    `the Prove-it layer intercepted them before the Prove inbox. See PHASE-4-RESULT.md.`);
  if (failures.length > 0) {
    console.log("");
    console.log("FAILURES:");
    for (const f of failures) console.log(`  - ${f}`);
  }
  console.log(`Overall: ${overallPass ? "PASS" : "FAIL"}`);
  process.exit(overallPass ? 0 : 1);
}

main();
