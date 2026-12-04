"use strict";
/*
 * Domonique Shield — Phase 1 Gate: test runner.
 *
 *   node gate/test-gate.js
 *
 * Runs the full suite twice (Run A and Run B) against the lab state
 * in gate/lab-state/ (generated first if missing), logs every Gate
 * decision to results/run-log.jsonl, and writes results/test-report.json.
 * Exits non-zero on any expectation mismatch or any Run A / Run B
 * outcome difference. Prints a per-test table and exits 0 only when
 * every test passes in both runs.
 *
 * The clock is injected (BASE_NOW) so expiry is deterministic: no
 * test waits in real time. "Stolen token after expiry" means the exact
 * same token, presented at a later simulated time.
 *
 * No network, no real accounts, no real mailbox. Node built-ins only.
 */

const fs = require("fs");
const path = require("path");
const {
  generateLabState,
  saveLabState,
  loadLabState,
  createGate,
} = require("./gate");

const PHASE_DIR = path.join(__dirname, "..");
const STATE_DIR = path.join(__dirname, "lab-state");
const RESULTS_DIR = path.join(PHASE_DIR, "results");
const AUDIT_PATH = path.join(RESULTS_DIR, "run-log.jsonl");
const REPORT_PATH = path.join(RESULTS_DIR, "test-report.json");

// Fixed simulated clock: 2026-12-02 18:00:00 UTC. All expiry math is
// relative to this, so runs are repeatable without waiting.
const BASE_NOW = 1796205600;

function ensureState() {
  if (!fs.existsSync(path.join(STATE_DIR, "accounts.json"))) {
    saveLabState(STATE_DIR, generateLabState());
  }
  return loadLabState(STATE_DIR);
}

function accountById(state, id) {
  return state.accounts.find((a) => a.id === id);
}

// One suite run against a fresh in-memory Gate loaded from lab state.
// Mutations (revocation) touch the in-memory copy only, never the disk.
function runSuite(state, runLabel) {
  const gate = createGate({ accounts: state.accounts, auditPath: AUDIT_PATH });
  const admin = accountById(state, "synthetic-lab-admin");
  const mailbox = accountById(state, "synthetic-test-mailbox");
  const results = [];

  function check(id, name, expected, actual) {
    const pass = actual.allowed === expected.allowed && actual.reason === expected.reason;
    results.push({ id, name, expected, actual: { allowed: actual.allowed, reason: actual.reason, explanation: actual.explanation }, pass });
    return actual;
  }

  // T01 — valid admin token, in scope, in time: release ALLOWED.
  {
    const token = gate.login({ accountId: admin.id, privateKeyPem: admin.privateKeyPem, ttlSeconds: 300, now: BASE_NOW });
    check("T01", "Admin release, valid token in scope in time",
      { allowed: true, reason: "OK" },
      gate.releaseFromQuarantine({ token, messageId: "SYNTHETIC-MSG-001", now: BASE_NOW }));
  }

  // T02 — valid mailbox token, read scope, in time: read ALLOWED.
  {
    const token = gate.login({ accountId: mailbox.id, privateKeyPem: mailbox.privateKeyPem, ttlSeconds: 300, now: BASE_NOW });
    check("T02", "Mailbox read, valid token in time",
      { allowed: true, reason: "OK" },
      gate.readMailbox({ token, now: BASE_NOW }));
  }

  // T03 — valid mailbox token (read-only) tried for release: DENIED, scope.
  {
    const token = gate.login({ accountId: mailbox.id, privateKeyPem: mailbox.privateKeyPem, ttlSeconds: 300, now: BASE_NOW });
    check("T03", "Mailbox token used for quarantine release (wrong scope)",
      { allowed: false, reason: "INSUFFICIENT_SCOPE" },
      gate.releaseFromQuarantine({ token, messageId: "SYNTHETIC-MSG-001", now: BASE_NOW }));
  }

  // T04 — DONE-WHEN TEST: stolen token after expiry. Same admin token,
  // issued with a 5-second life, presented 60 seconds later: DENIED, expired.
  {
    const token = gate.login({ accountId: admin.id, privateKeyPem: admin.privateKeyPem, ttlSeconds: 5, now: BASE_NOW });
    check("T04", "Stolen admin token presented after expiry (done-when test)",
      { allowed: false, reason: "TOKEN_EXPIRED" },
      gate.releaseFromQuarantine({ token, messageId: "SYNTHETIC-MSG-001", now: BASE_NOW + 60 }));
  }

  // T05 — boundary: same short-lived token presented 1 second before expiry: ALLOWED.
  {
    const token = gate.login({ accountId: admin.id, privateKeyPem: admin.privateKeyPem, ttlSeconds: 5, now: BASE_NOW });
    check("T05", "Admin token presented 1s before expiry",
      { allowed: true, reason: "OK" },
      gate.releaseFromQuarantine({ token, messageId: "SYNTHETIC-MSG-001", now: BASE_NOW + 4 }));
  }

  // T06 — tampered payload: scope escalated in the token body: DENIED, bad signature.
  {
    const token = gate.login({ accountId: mailbox.id, privateKeyPem: mailbox.privateKeyPem, ttlSeconds: 300, now: BASE_NOW });
    const parts = token.split(".");
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    payload.scopes = ["mailbox:read", "mailbox:quarantine-release"];
    parts[1] = Buffer.from(JSON.stringify(payload)).toString("base64url");
    check("T06", "Tampered token payload (scope escalated)",
      { allowed: false, reason: "BAD_SIGNATURE" },
      gate.releaseFromQuarantine({ token: parts.join("."), messageId: "SYNTHETIC-MSG-001", now: BASE_NOW }));
  }

  // T07 — tampered signature bytes: DENIED, bad signature.
  {
    const token = gate.login({ accountId: admin.id, privateKeyPem: admin.privateKeyPem, ttlSeconds: 300, now: BASE_NOW });
    const parts = token.split(".");
    const sig = Buffer.from(parts[2], "base64url");
    sig[0] ^= 0xff;
    parts[2] = sig.toString("base64url");
    check("T07", "Tampered token signature",
      { allowed: false, reason: "BAD_SIGNATURE" },
      gate.releaseFromQuarantine({ token: parts.join("."), messageId: "SYNTHETIC-MSG-001", now: BASE_NOW }));
  }

  // T08 — token naming an account the Gate does not know: DENIED.
  {
    const token = gate.login({ accountId: admin.id, privateKeyPem: admin.privateKeyPem, ttlSeconds: 300, now: BASE_NOW });
    const parts = token.split(".");
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    payload.sub = "synthetic-unknown-account";
    parts[1] = Buffer.from(JSON.stringify(payload)).toString("base64url");
    check("T08", "Token for unknown account",
      { allowed: false, reason: "UNKNOWN_ACCOUNT" },
      gate.releaseFromQuarantine({ token: parts.join("."), messageId: "SYNTHETIC-MSG-001", now: BASE_NOW }));
  }

  // T09 — admin account revoked, then its (still in-time) token presented: DENIED, revoked.
  {
    const gate2 = createGate({ accounts: state.accounts, auditPath: AUDIT_PATH });
    const token = gate2.login({ accountId: admin.id, privateKeyPem: admin.privateKeyPem, ttlSeconds: 300, now: BASE_NOW });
    gate2.revokeAccount(admin.id);
    check("T09", "Token presented after account revoked",
      { allowed: false, reason: "ACCOUNT_REVOKED" },
      gate2.releaseFromQuarantine({ token, messageId: "SYNTHETIC-MSG-001", now: BASE_NOW }));
  }

  // T10 — malformed token (not three parts): DENIED.
  check("T10", "Malformed token",
    { allowed: false, reason: "MALFORMED_TOKEN" },
    gate.releaseFromQuarantine({ token: "not-a-token", messageId: "SYNTHETIC-MSG-001", now: BASE_NOW }));

  // T11 — expired token used for read (expiry applies to every action): DENIED, expired.
  {
    const token = gate.login({ accountId: mailbox.id, privateKeyPem: mailbox.privateKeyPem, ttlSeconds: 5, now: BASE_NOW });
    check("T11", "Expired mailbox token used for read",
      { allowed: false, reason: "TOKEN_EXPIRED" },
      gate.readMailbox({ token, now: BASE_NOW + 60 }));
  }

  return { runLabel, results };
}

function main() {
  fs.mkdirSync(RESULTS_DIR, { recursive: true });
  fs.writeFileSync(AUDIT_PATH, "");
  const state = ensureState();
  const runA = runSuite(state, "A");
  const runB = runSuite(state, "B");

  const byId = {};
  for (const r of runA.results) byId[r.id] = { a: r };
  for (const r of runB.results) byId[r.id].b = r;

  const perTest = Object.keys(byId).sort().map((id) => {
    const { a, b } = byId[id];
    const repeatable = a.actual.allowed === b.actual.allowed && a.actual.reason === b.actual.reason;
    return {
      id,
      name: a.name,
      expected: a.expected,
      runA: a.actual,
      runB: b.actual,
      pass: a.pass && b.pass,
      repeatable,
    };
  });

  const passed = perTest.filter((t) => t.pass).length;
  const repeatable = perTest.filter((t) => t.repeatable).length;
  const overallPass = passed === perTest.length && repeatable === perTest.length;

  const report = {
    name: "Domonique Shield — Phase 1 Gate test report",
    totalTests: perTest.length,
    passed,
    repeatable,
    overallPass,
    doneWhen: "T04 — stolen test token expires and cannot complete a sensitive action",
    doneWhenPass: perTest.find((t) => t.id === "T04").pass,
    perTest: perTest.map((t) => ({
      id: t.id,
      name: t.name,
      expected: t.expected,
      runA: { allowed: t.runA.allowed, reason: t.runA.reason },
      runB: { allowed: t.runB.allowed, reason: t.runB.reason },
      pass: t.pass,
      repeatable: t.repeatable,
    })),
  };
  fs.writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2) + "\n");

  console.log("Domonique Shield — Phase 1 Gate test run");
  console.log("Lab accounts: synthetic-test-mailbox, synthetic-lab-admin (SYNTHETIC only)");
  console.log("");
  for (const t of perTest) {
    const aOut = t.runA.allowed ? "ALLOWED" : `DENIED (${t.runA.reason})`;
    const bOut = t.runB.allowed ? "ALLOWED" : `DENIED (${t.runB.reason})`;
    console.log(`${t.id} ${t.pass ? "PASS" : "FAIL"}  ${t.name}`);
    console.log(`     expected: ${t.expected.allowed ? "ALLOWED" : `DENIED (${t.expected.reason})`} | run A: ${aOut} | run B: ${bOut}`);
  }
  console.log("");
  console.log(`Tests passed: ${passed}/${perTest.length} (both runs)`);
  console.log(`Repeatable (A == B): ${repeatable}/${perTest.length}`);
  console.log(`Done-when test T04 (stolen token expired): ${report.doneWhenPass ? "PASS" : "FAIL"}`);
  console.log(`Overall: ${overallPass ? "PASS" : "FAIL"}`);
  console.log(`Audit log: ${AUDIT_PATH}`);
  console.log(`Report: ${REPORT_PATH}`);
  if (!overallPass) process.exit(1);
}

main();
