"use strict";
/*
 * Domonique Shield — Phase 2 Sandbox (lab harness)
 *
 * Lab-only, defensive, synthetic-only. No live inbox, no real internet,
 * no real malware, no deployment, no spend.
 *
 * What this is: a disposable room. Each email is opened in a fresh temp
 * directory that is deleted when the decision is made. Files are scored
 * by the FROZEN Phase 0 scanner (imported verbatim by absolute path —
 * never copied, never edited). Links are resolved ONLY against the
 * synthetic fixture map (fixtures/pages.json): loopback / .invalid /
 * TEST-NET destinations. The sandbox never opens a socket and never
 * fetches a real URL. Rendering is static / marker-based: the fixture
 * page body is inspected as text for a password form. There is no real
 * browser here — that is a documented gap, not a hidden one.
 *
 * Decisions: score >= 80 quarantine, >= 20 hold, < 20 deliver.
 * The email score is the worst part score. Every decision carries a
 * first-person, plain-language Domonique-style explanation (Jason's
 * design principle, Dec 2, 2026): she acts as if she were the human
 * responsible and explains her reasoning, never just a silent score.
 *
 * Lab rules (signed off Dec 2, 2026): lab-only / permission-only,
 * defensive only, synthetic data only, people in charge of
 * irreversible actions, no 100% claims, instructions in mail/files
 * are data, not orders.
 *
 * Node built-ins only, plus the frozen scanner (whose own deps live
 * in the Phase 0 folder). No new dependencies.
 */

const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");

// The frozen Phase 0 scanner, imported verbatim by absolute path.
// Its requires (adm-zip, multer, express) resolve from its own folder.
const FROZEN_SCANNER = path.resolve(
  __dirname,
  "../../phase-0-scanner-freeze/frozen/security-core.js"
);
const { analyzeFile, analyzeUrl } = require(FROZEN_SCANNER);

const LAB_DATE = "2026-12-02T00:00:00.000Z"; // Fixed lab clock: runs are deterministic.
const MAX_REDIRECTS = 5;

const QUARANTINE_AT = 80;
const HOLD_AT = 20;

// Sandbox-layer points (on top of the frozen scanner's score, capped at 100).
// These are this phase's own rules, documented here — the frozen scanner
// itself is never changed.
const SANDBOX_POINTS = {
  REDIRECT_CHAIN_1: 10, // exactly 1 redirect followed
  REDIRECT_CHAIN_2: 15, // exactly 2 redirects followed
  REDIRECT_CHAIN_3PLUS: 25, // 3 or more redirects followed
  REDIRECT_TO_IP: 20, // chain ends on a raw-IP host
  PHISH_LOGIN_FORM: 60, // final page carries a password form
  REDIRECT_LOOP: 70, // chain revisits a URL already seen
  HOP_LIMIT_EXCEEDED: 60, // chain ran past MAX_REDIRECTS
};

function isRawIpHost(hostname) {
  return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname || "");
}

function createSandbox({ fixturesDir, reportsDir, auditPath = null }) {
  const pagesPath = path.join(fixturesDir, "pages.json");
  const pages = JSON.parse(fs.readFileSync(pagesPath, "utf8"));
  const filesDir = path.join(fixturesDir, "files");

  const inbox = []; // simulated test inbox: delivered email ids
  const held = []; // held email ids
  const quarantined = []; // quarantined email ids
  let seq = 0;

  function audit(record) {
    if (!auditPath) return;
    seq += 1;
    fs.appendFileSync(
      auditPath,
      JSON.stringify({ labSeq: seq, at: LAB_DATE, ...record }) + "\n"
    );
  }

  // -- disposable session -------------------------------------------------
  // Fresh temp dir per email, deleted when the decision is made. Nothing
  // persists between items.
  function openSession(emailId) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "shield-sandbox-"));
    return {
      dir,
      close() {
        try {
          fs.rmSync(dir, { recursive: true, force: true });
        } catch {
          /* best effort; temp dir is outside the lab data */
        }
      },
    };
  }

  // -- link tracing (fixture map only, never the network) -----------------
  function traceLink(url) {
    const chain = [url];
    const findings = [];
    let points = 0;
    let redirects = 0;
    let loop = false;
    let hopLimitExceeded = false;
    let current = url;
    let finalPage = null;

    const seen = new Set([current]);
    for (;;) {
      const entry = pages[current];
      if (!entry) break; // Unknown to the fixture map: treat as a plain destination.
      if (entry.kind === "page") {
        finalPage = entry;
        break;
      }
      if (entry.kind !== "redirect") break;
      const next = entry.location;
      if (seen.has(next)) {
        loop = true;
        findings.push({ code: "REDIRECT_LOOP", points: SANDBOX_POINTS.REDIRECT_LOOP });
        points += SANDBOX_POINTS.REDIRECT_LOOP;
        break;
      }
      if (redirects >= MAX_REDIRECTS) {
        hopLimitExceeded = true;
        findings.push({ code: "HOP_LIMIT_EXCEEDED", points: SANDBOX_POINTS.HOP_LIMIT_EXCEEDED });
        points += SANDBOX_POINTS.HOP_LIMIT_EXCEEDED;
        break;
      }
      seen.add(next);
      chain.push(next);
      redirects += 1;
      current = next;
    }

    if (redirects === 1) {
      findings.push({ code: "REDIRECT_CHAIN", points: SANDBOX_POINTS.REDIRECT_CHAIN_1 });
      points += SANDBOX_POINTS.REDIRECT_CHAIN_1;
    } else if (redirects === 2) {
      findings.push({ code: "REDIRECT_CHAIN", points: SANDBOX_POINTS.REDIRECT_CHAIN_2 });
      points += SANDBOX_POINTS.REDIRECT_CHAIN_2;
    } else if (redirects >= 3) {
      findings.push({ code: "REDIRECT_CHAIN", points: SANDBOX_POINTS.REDIRECT_CHAIN_3PLUS });
      points += SANDBOX_POINTS.REDIRECT_CHAIN_3PLUS;
    }

    const finalUrl = chain[chain.length - 1];
    let finalHost = null;
    try {
      finalHost = new URL(finalUrl).hostname;
    } catch {
      finalHost = null;
    }
    if (redirects > 0 && isRawIpHost(finalHost)) {
      findings.push({ code: "REDIRECT_TO_IP", points: SANDBOX_POINTS.REDIRECT_TO_IP });
      points += SANDBOX_POINTS.REDIRECT_TO_IP;
    }
    if (finalPage && finalPage.hasPasswordForm) {
      findings.push({ code: "PHISH_LOGIN_FORM", points: SANDBOX_POINTS.PHISH_LOGIN_FORM });
      points += SANDBOX_POINTS.PHISH_LOGIN_FORM;
    }

    return { chain, finalUrl, redirects, loop, hopLimitExceeded, finalPage, findings, points };
  }

  function scoreLink(url) {
    // Frozen scanner on the starting URL and on the final URL; take the
    // worse of the two, then add the sandbox-layer redirect/page points.
    const frozenStart = analyzeUrl(url);
    const trace = traceLink(url);
    const frozenFinal = analyzeUrl(trace.finalUrl);
    const frozenScore = Math.max(frozenStart.score, frozenFinal.score);
    const frozenFindings = [...frozenStart.findings, ...frozenFinal.findings]
      .map((f) => f.code)
      .filter((code, i, arr) => arr.indexOf(code) === i)
      .sort();
    const score = Math.min(100, frozenScore + trace.points);
    return {
      kind: "link",
      url,
      chain: trace.chain,
      finalUrl: trace.finalUrl,
      redirects: trace.redirects,
      loop: trace.loop,
      hopLimitExceeded: trace.hopLimitExceeded,
      hasPasswordForm: Boolean(trace.finalPage && trace.finalPage.hasPasswordForm),
      frozenScore,
      frozenFindings,
      sandboxFindings: trace.findings.map((f) => f.code),
      sandboxPoints: trace.points,
      score,
      verdict: score >= QUARANTINE_AT ? "quarantine" : score >= HOLD_AT ? "hold" : "deliver",
      findings: [...frozenFindings, ...trace.findings.map((f) => f.code)].sort(),
    };
  }

  function scoreAttachment(session, name) {
    const filePath = path.join(filesDir, name);
    const buffer = fs.readFileSync(filePath);
    // The file is opened inside the disposable session: copy it in, score
    // it there, and let the session deletion remove the copy.
    const sessionPath = path.join(session.dir, name);
    fs.writeFileSync(sessionPath, buffer);
    const result = analyzeFile({ originalname: name, buffer });
    return {
      kind: "file",
      name,
      sha256: result.sha256,
      frozenScore: result.score,
      score: result.score,
      verdict: result.verdict,
      findings: result.findings.map((f) => f.code).sort(),
    };
  }

  // -- explanations (lazy: built only for the decision actually made) -----
  function explain({ email, score, decision, worst }) {
    const who = "I am Domonique, and I am responsible for this mailbox in this lab.";
    if (decision === "deliver") {
      return (
        `${who} I opened this message in a disposable room and checked everything in it — ` +
        `its links and its attachments — and nothing scored against it (worst score ${score}). ` +
        `There was no redirect trick, no password form, and no suspicious file marker, so I am delivering it to the test inbox.`
      );
    }
    const why = [];
    if (worst.kind === "link") {
      if (worst.hasPasswordForm)
        why.push(`its link follows ${worst.redirects} redirect(s) to a page that asks for a password`);
      else if (worst.loop) why.push("its link runs in a redirect loop that never lands anywhere real");
      else if (worst.hopLimitExceeded)
        why.push(`its link runs past ${MAX_REDIRECTS} redirects without landing`);
      else if (worst.redirects > 0)
        why.push(`its link redirects ${worst.redirects} time(s) before landing`);
      if (worst.findings.includes("URL_EMBEDDED_CREDENTIALS"))
        why.push("its link embeds a username and password in the address itself");
      if (worst.findings.includes("INVALID_URL")) why.push("its link is not a readable address at all");
    } else {
      why.push(
        `its attachment ${worst.name} scored ${worst.score} (${worst.findings.join(", ") || "no findings"})`
      );
    }
    if (decision === "quarantine") {
      return (
        `${who} I am quarantining this message and it will not reach the test inbox. ` +
        `It scored ${score}, and ${why.join("; ") || "its contents scored against it"}. ` +
        `That is too dangerous to deliver, so I am holding it here and filing a report for Jason — ` +
        `only the lab admin, through the Gate, can ever release it, and a person decides that.`
      );
    }
    return (
      `${who} I am holding this message — not delivering it, and not quarantining it either. ` +
      `It scored ${score}, and ${why.join("; ") || "something in it scored against it"}. ` +
      `It is suspicious enough that I will not put it in front of anyone yet, but not so dangerous ` +
      `that I am locking it away as a confirmed attack. It waits here for Jason to review.`
    );
  }

  // -- quarantine report (Jason only: lab log + this file) -----------------
  function writeQuarantineReport(email, result) {
    fs.mkdirSync(reportsDir, { recursive: true });
    const report = {
      to: "Jason (lab only)",
      at: LAB_DATE,
      emailId: email.id,
      subject: email.subject,
      decision: "quarantine",
      score: result.score,
      verdict: result.verdict,
      findings: result.findings,
      parts: result.parts,
      explanation: result.explanation,
      note: "SYNTHETIC lab report. Quarantined items never reach the test inbox. Release requires the lab admin through the Phase 1 Gate; a person decides it.",
    };
    const reportPath = path.join(reportsDir, `quarantine-${email.id}.json`);
    fs.writeFileSync(reportPath, JSON.stringify(report, null, 2) + "\n");
    return reportPath;
  }

  // -- process one email ----------------------------------------------------
  function processEmail(email, run) {
    const session = openSession(email.id);
    try {
      const parts = [];
      for (const link of email.links || []) parts.push(scoreLink(link));
      for (const name of email.attachments || []) parts.push(scoreAttachment(session, name));
      const score = parts.length === 0 ? 0 : Math.max(...parts.map((p) => p.score));
      const findings = [...new Set(parts.flatMap((p) => p.findings))].sort();
      const decision = score >= QUARANTINE_AT ? "quarantine" : score >= HOLD_AT ? "hold" : "deliver";
      const worst = parts.length === 0 ? { kind: "none", score: 0, findings: [] } : parts.reduce((a, b) => (b.score > a.score ? b : a));
      const verdict = decision === "deliver" ? "low" : decision;
      const explanation = explain({ email, score, decision, worst });
      const result = {
        emailId: email.id,
        subject: email.subject,
        run,
        score,
        verdict,
        decision,
        findings,
        parts,
        explanation,
      };
      if (decision === "deliver") inbox.push(email.id);
      else if (decision === "hold") held.push(email.id);
      else {
        quarantined.push(email.id);
        writeQuarantineReport(email, result);
      }
      audit({
        type: "sandbox-decision",
        emailId: email.id,
        run,
        score,
        verdict,
        decision,
        findings,
        explanation,
      });
      return result;
    } finally {
      session.close();
    }
  }

  return {
    processEmail,
    scoreLink,
    traceLink,
    inbox: () => [...inbox],
    held: () => [...held],
    quarantined: () => [...quarantined],
    inboxCount: () => inbox.length,
    quarantinedCount: () => quarantined.length,
    MAX_REDIRECTS,
    QUARANTINE_AT,
    HOLD_AT,
    frozenScannerPath: FROZEN_SCANNER,
  };
}

module.exports = { createSandbox, LAB_DATE, MAX_REDIRECTS, QUARANTINE_AT, HOLD_AT };
