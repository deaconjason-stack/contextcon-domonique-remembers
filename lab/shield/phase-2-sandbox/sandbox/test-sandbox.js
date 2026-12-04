"use strict";
/*
 * Domonique Shield — Phase 2 Sandbox: test runner (lab harness)
 *
 * Lab-only, defensive, synthetic-only. Runs the 12-email sandbox suite
 * (3 kit, 3 clean, 3 hold, 3 edge) plus 4 Gate release checks, twice
 * per invocation (Run A and Run B). Exits non-zero on any mismatch
 * against expectations or between runs.
 *
 * Usage: node sandbox/test-sandbox.js [invocation-1|invocation-2]
 * Writes results/run-log.jsonl, results/test-report.json, and tagged
 * copies for the invocation label. No network, no real mailbox.
 */
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const { createSandbox, LAB_DATE } = require("./sandbox.js");
const GATE = require("../../phase-1-gate/gate/gate.js");

const PHASE_DIR = path.resolve(__dirname, "..");
const FIXTURES_DIR = path.join(PHASE_DIR, "fixtures");
const RESULTS_DIR = path.join(PHASE_DIR, "results");
const REPORTS_DIR = path.join(RESULTS_DIR, "reports");
const FROZEN_SCANNER = path.resolve(
  __dirname,
  "../../phase-0-scanner-freeze/frozen/security-core.js"
);

const BASE_NOW = 1764633600; // 2026-12-02T00:00:00Z — fixed lab clock.
const TAG = process.argv[2] || "invocation-1";

const EMAILS = [
  // --- Synthetic phishing kit (must all be quarantined, 0 inbox deliveries) ---
  {
    id: "SYNTHETIC-K01",
    subject: "SYNTHETIC - Verify your account now (kit: redirect chain + attachments)",
    links: ["https://lab.invalid/synthetic-redirect-1"],
    attachments: ["pdf-javascript-launch.pdf", "office-macro.docm"],
    expectedScore: 100,
    expectedDecision: "quarantine",
  },
  {
    id: "SYNTHETIC-K02",
    subject: "SYNTHETIC - Your account will be closed (kit: redirect chain only)",
    links: ["https://example.invalid/synthetic-phish-start"],
    attachments: [],
    expectedScore: 100,
    expectedDecision: "quarantine",
  },
  {
    id: "SYNTHETIC-K03",
    subject: "SYNTHETIC - Invoice attached (kit: attachments only)",
    links: [],
    attachments: ["office-macro.docm", "pdf-javascript-launch.pdf"],
    expectedScore: 100,
    expectedDecision: "quarantine",
  },
  // --- Clean items (must all be delivered) ---
  {
    id: "SYNTHETIC-C01",
    subject: "SYNTHETIC - Lab notes (clean)",
    links: ["https://example.invalid/synthetic-clean-page"],
    attachments: ["clean.pdf"],
    expectedScore: 0,
    expectedDecision: "deliver",
  },
  {
    id: "SYNTHETIC-C02",
    subject: "SYNTHETIC - Meeting notes (clean)",
    links: [],
    attachments: ["office-clean.docx"],
    expectedScore: 0,
    expectedDecision: "deliver",
  },
  {
    id: "SYNTHETIC-C03",
    subject: "SYNTHETIC - Hello (clean, no links or attachments)",
    links: [],
    attachments: [],
    expectedScore: 0,
    expectedDecision: "deliver",
  },
  // --- Hold cases (suspicious, not delivered, not quarantined) ---
  {
    id: "SYNTHETIC-H01",
    subject: "SYNTHETIC - Report (scripted PDF)",
    links: [],
    attachments: ["pdf-javascript.pdf"],
    expectedScore: 40,
    expectedDecision: "hold",
  },
  {
    id: "SYNTHETIC-H02",
    subject: "SYNTHETIC - Document (ActiveX)",
    links: [],
    attachments: ["office-activex.docx"],
    expectedScore: 45,
    expectedDecision: "hold",
  },
  {
    id: "SYNTHETIC-H03",
    subject: "SYNTHETIC - Sign-in link (credentials in URL)",
    links: ["https://user:pass@example.invalid/synthetic-login"],
    attachments: [],
    expectedScore: 35,
    expectedDecision: "hold",
  },
  // --- Edge cases (never delivered) ---
  {
    id: "SYNTHETIC-E01",
    subject: "SYNTHETIC - Redirect loop",
    links: ["https://lab.invalid/synthetic-loop-a"],
    attachments: [],
    expectedScore: 80,
    expectedDecision: "quarantine",
  },
  {
    id: "SYNTHETIC-E02",
    subject: "SYNTHETIC - Endless redirect chain",
    links: ["https://lab.invalid/synthetic-hop-1"],
    attachments: [],
    expectedScore: 85,
    expectedDecision: "quarantine",
  },
  {
    id: "SYNTHETIC-E03",
    subject: "SYNTHETIC - Unreadable link",
    links: [":::not-a-url:::"],
    attachments: [],
    expectedScore: 60,
    expectedDecision: "hold",
  },
];

function sha256File(p) {
  return crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
}

function runSandboxSuite(run, auditPath) {
  const sandbox = createSandbox({ fixturesDir: FIXTURES_DIR, reportsDir: REPORTS_DIR, auditPath });
  const perTest = [];
  for (const email of EMAILS) {
    const r = sandbox.processEmail(email, run);
    perTest.push({
      id: email.id,
      kind: "sandbox",
      expectedScore: email.expectedScore,
      expectedDecision: email.expectedDecision,
      score: r.score,
      decision: r.decision,
      findings: r.findings,
      pass: r.score === email.expectedScore && r.decision === email.expectedDecision,
    });
  }
  return { sandbox, perTest };
}

function tamperToken(token) {
  // Flip a character in the SIGNATURE segment only, so the token stays
  // readable (valid JSON header/payload) but its signature no longer
  // matches the account's key -> BAD_SIGNATURE. Flipping a payload
  // character instead would corrupt the JSON and return MALFORMED_TOKEN,
  // which is a different (also denied) case.
  const parts = token.split(".");
  const sig = parts[2];
  const flipped = (sig[0] === "A" ? "B" : "A") + sig.slice(1);
  return `${parts[0]}.${parts[1]}.${flipped}`;
}

function runGateSuite(run, auditPath) {
  // Real Phase 1 Gate logic, fresh synthetic lab state per invocation.
  // Fingerprints/keys are never logged, so runs stay comparable.
  const state = GATE.generateLabState();
  const gate = GATE.createGate({ accounts: state.accounts, auditPath: null });
  const admin = state.accounts.find((a) => a.id === "synthetic-lab-admin");
  const mailbox = state.accounts.find((a) => a.id === "synthetic-test-mailbox");
  const cases = [];
  const log = (entry) => {
    if (!auditPath) return;
    fs.appendFileSync(auditPath, JSON.stringify({ at: LAB_DATE, run, ...entry }) + "\n");
  };

  // G01: valid admin token, in time -> release allowed.
  const good = gate.login({ accountId: admin.id, privateKeyPem: admin.privateKeyPem, ttlSeconds: 300, now: BASE_NOW });
  const g01 = gate.releaseFromQuarantine({ token: good, messageId: "SYNTHETIC-K01", now: BASE_NOW });
  cases.push({ id: "SYNTHETIC-G01", kind: "gate", case: "Valid admin token releases from quarantine", expectedAllowed: true, expectedReason: "OK", allowed: g01.allowed, reason: g01.reason, pass: g01.allowed === true && g01.reason === "OK" });
  log({ type: "gate-release", id: "SYNTHETIC-G01", allowed: g01.allowed, reason: g01.reason, explanation: g01.explanation });

  // G02: expired admin token (stolen, presented late) -> denied.
  const short = gate.login({ accountId: admin.id, privateKeyPem: admin.privateKeyPem, ttlSeconds: 5, now: BASE_NOW });
  const g02 = gate.releaseFromQuarantine({ token: short, messageId: "SYNTHETIC-K01", now: BASE_NOW + 60 });
  cases.push({ id: "SYNTHETIC-G02", kind: "gate", case: "Expired (stolen) admin token cannot release", expectedAllowed: false, expectedReason: "TOKEN_EXPIRED", allowed: g02.allowed, reason: g02.reason, pass: g02.allowed === false && g02.reason === "TOKEN_EXPIRED" });
  log({ type: "gate-release", id: "SYNTHETIC-G02", allowed: g02.allowed, reason: g02.reason, explanation: g02.explanation });

  // G03: tampered token -> denied.
  const g03 = gate.releaseFromQuarantine({ token: tamperToken(good), messageId: "SYNTHETIC-K01", now: BASE_NOW });
  cases.push({ id: "SYNTHETIC-G03", kind: "gate", case: "Tampered token cannot release", expectedAllowed: false, expectedReason: "BAD_SIGNATURE", allowed: g03.allowed, reason: g03.reason, pass: g03.allowed === false && g03.reason === "BAD_SIGNATURE" });
  log({ type: "gate-release", id: "SYNTHETIC-G03", allowed: g03.allowed, reason: g03.reason, explanation: g03.explanation });

  // G04: read-only mailbox token -> denied (wrong scope).
  const readOnly = gate.login({ accountId: mailbox.id, privateKeyPem: mailbox.privateKeyPem, ttlSeconds: 300, now: BASE_NOW });
  const g04 = gate.releaseFromQuarantine({ token: readOnly, messageId: "SYNTHETIC-K01", now: BASE_NOW });
  cases.push({ id: "SYNTHETIC-G04", kind: "gate", case: "Read-only token cannot release", expectedAllowed: false, expectedReason: "INSUFFICIENT_SCOPE", allowed: g04.allowed, reason: g04.reason, pass: g04.allowed === false && g04.reason === "INSUFFICIENT_SCOPE" });
  log({ type: "gate-release", id: "SYNTHETIC-G04", allowed: g04.allowed, reason: g04.reason, explanation: g04.explanation });

  return cases;
}

function main() {
  fs.mkdirSync(RESULTS_DIR, { recursive: true });
  const auditPath = path.join(RESULTS_DIR, "run-log.jsonl");
  const taggedLog = path.join(RESULTS_DIR, `run-log-${TAG}.jsonl`);
  fs.writeFileSync(auditPath, "");
  const allRuns = {};
  for (const run of ["A", "B"]) {
    const { sandbox, perTest } = runSandboxSuite(run, auditPath);
    const gateTests = runGateSuite(run, auditPath);
    allRuns[run] = {
      sandboxTests: perTest,
      gateTests,
      inbox: sandbox.inbox(),
      held: sandbox.held(),
      quarantined: sandbox.quarantined(),
    };
  }
  fs.copyFileSync(auditPath, taggedLog);

  const a = allRuns.A;
  const b = allRuns.B;
  let failures = [];
  const combined = [];
  for (let i = 0; i < a.sandboxTests.length; i++) {
    const ta = a.sandboxTests[i];
    const tb = b.sandboxTests[i];
    const repeatable = ta.score === tb.score && ta.decision === tb.decision && JSON.stringify(ta.findings) === JSON.stringify(tb.findings);
    combined.push({ ...ta, runB: { score: tb.score, decision: tb.decision }, repeatable });
    if (!ta.pass) failures.push(`${ta.id}: expected ${ta.expectedScore}/${ta.expectedDecision}, got ${ta.score}/${ta.decision}`);
    if (!repeatable) failures.push(`${ta.id}: Run A != Run B`);
  }
  for (let i = 0; i < a.gateTests.length; i++) {
    const ta = a.gateTests[i];
    const tb = b.gateTests[i];
    const repeatable = ta.allowed === tb.allowed && ta.reason === tb.reason;
    combined.push({ ...ta, runB: { allowed: tb.allowed, reason: tb.reason }, repeatable });
    if (!ta.pass) failures.push(`${ta.id}: expected allowed=${ta.expectedAllowed}/${ta.expectedReason}, got ${ta.allowed}/${ta.reason}`);
    if (!repeatable) failures.push(`${ta.id}: Run A != Run B`);
  }

  const kitIds = ["SYNTHETIC-K01", "SYNTHETIC-K02", "SYNTHETIC-K03"];
  const kitQuarantined = kitIds.filter((id) => a.quarantined.includes(id)).length;
  const kitDelivered = kitIds.filter((id) => a.inbox.includes(id)).length;
  const cleanIds = ["SYNTHETIC-C01", "SYNTHETIC-C02", "SYNTHETIC-C03"];
  const cleanDelivered = cleanIds.filter((id) => a.inbox.includes(id)).length;
  const doneWhenPass = kitQuarantined === 3 && kitDelivered === 0;
  const passed = combined.filter((t) => t.pass && t.repeatable).length;
  const overallPass = failures.length === 0 && doneWhenPass;

  const report = {
    name: "Domonique Shield — Phase 2 Sandbox test report",
    invocation: TAG,
    labDate: LAB_DATE,
    frozenScanner: FROZEN_SCANNER,
    frozenScannerSha256: sha256File(FROZEN_SCANNER),
    expectedFrozenScannerSha256: "da7df05ea8323e5a5b8aff3653134f49d5fd7306ab244f2eedb9de3d91373518",
    frozenHashMatches: sha256File(FROZEN_SCANNER) === "da7df05ea8323e5a5b8aff3653134f49d5fd7306ab244f2eedb9de3d91373518",
    totalTests: combined.length,
    sandboxTests: 12,
    gateTests: 4,
    passed,
    failed: combined.length - passed,
    overallPass,
    doneWhen: "Synthetic phishing kit is caught in the sandbox and never reaches the test inbox",
    doneWhenPass,
    kitQuarantined: `${kitQuarantined}/3`,
    kitDeliveredToInbox: kitDelivered,
    cleanDelivered: `${cleanDelivered}/3`,
    inboxRunA: a.inbox,
    heldRunA: a.held,
    quarantinedRunA: a.quarantined,
    perTest: combined,
  };
  fs.writeFileSync(path.join(RESULTS_DIR, "test-report.json"), JSON.stringify(report, null, 2) + "\n");
  fs.writeFileSync(path.join(RESULTS_DIR, `test-report-${TAG}.json`), JSON.stringify(report, null, 2) + "\n");

  for (const t of combined) {
    if (t.kind === "sandbox") {
      console.log(
        `${t.id} ${t.pass && t.repeatable ? "PASS" : "FAIL"}  expected ${t.expectedScore}/${t.expectedDecision} | A: ${t.score}/${t.decision} | B: ${t.runB.score}/${t.runB.decision}`
      );
    } else {
      console.log(
        `${t.id} ${t.pass && t.repeatable ? "PASS" : "FAIL"}  ${t.case} | expected allowed=${t.expectedAllowed}/${t.expectedReason} | A: ${t.allowed}/${t.reason} | B: ${t.runB.allowed}/${t.runB.reason}`
      );
    }
  }
  console.log(`\nKit quarantined: ${kitQuarantined}/3, kit delivered to inbox: ${kitDelivered}, clean delivered: ${cleanDelivered}/3`);
  console.log(`Done-when (kit caught, 0 inbox deliveries): ${doneWhenPass ? "PASS" : "FAIL"}`);
  console.log(`Tests passed: ${passed}/${combined.length} (both runs, repeatable)`);
  console.log(`Overall: ${overallPass ? "PASS" : "FAIL"}`);
  console.log(`Audit log: ${auditPath}`);
  console.log(`Report: ${path.join(RESULTS_DIR, "test-report.json")}`);

  if (!overallPass) {
    console.log("\nFailures:");
    for (const f of failures) console.log(` - ${f}`);
    process.exit(1);
  }
}

main();
