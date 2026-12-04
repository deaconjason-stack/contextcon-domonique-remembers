"use strict";
/**
 * Domonique Shield — Phase 0 runner.
 *
 * Runs the FROZEN scanner (frozen/security-core.js, never modified) over the
 * synthetic corpus (corpus/MANIFEST.json) TWICE (run A and run B), logs every
 * decision to results/run-log.jsonl, compares A vs B, and checks every case
 * against its manifest expectation.
 *
 * Exit code 0 only when BOTH hold:
 *   1. every case scores identically in run A and run B (repeatability), and
 *   2. every case matches its manifest expectation (score, verdict, findings).
 * Any mismatch is listed explicitly and exits non-zero. Expectations are
 * never silently adjusted — a mismatch is a finding to report, not to edit away.
 *
 * No URL is fetched. No network, no inbox, no real malware. Static analysis only.
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const ROOT = __dirname;
const FROZEN = path.join(ROOT, "frozen", "security-core.js");
const MANIFEST_PATH = path.join(ROOT, "corpus", "MANIFEST.json");
const CASES_DIR = path.join(ROOT, "corpus", "cases");
const RESULTS_DIR = path.join(ROOT, "results");
const LOG_PATH = path.join(RESULTS_DIR, "run-log.jsonl");
const REPORT_PATH = path.join(RESULTS_DIR, "repeatability-report.json");

const { analyzeFile, analyzeUrl } = require(FROZEN);

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}
function sortedCodes(findings) {
  return (findings || []).map((f) => f.code).sort();
}
function sameStringArray(a, b) {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

function main() {
  fs.mkdirSync(RESULTS_DIR, { recursive: true });
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, "utf-8"));
  const frozenHash = sha256(fs.readFileSync(FROZEN));
  const cases = manifest.cases;

  const logLines = [];
  const perCase = {}; // id -> { A: result, B: result, expected }

  for (const run of ["A", "B"]) {
    for (const c of cases) {
      let result;
      let fileHash = null;
      if (c.kind === "file") {
        const filePath = path.join(CASES_DIR, c.filename);
        const buf = fs.readFileSync(filePath);
        fileHash = sha256(buf);
        if (fileHash !== c.sha256) {
          throw new Error(
            `Corpus integrity failure: ${c.id} ${c.filename} sha256 ${fileHash} ` +
            `does not match manifest ${c.sha256}. Regenerate the corpus; do not run on a changed corpus.`
          );
        }
        result = analyzeFile({ originalname: c.filename, buffer: buf });
      } else if (c.kind === "url") {
        result = analyzeUrl(c.url);
      } else {
        throw new Error(`Unknown case kind for ${c.id}: ${c.kind}`);
      }

      const codes = sortedCodes(result.findings);
      const expectedCodes = [...c.expected_findings].sort();
      const expectationProblems = [];
      if (result.score !== c.expected_score) {
        expectationProblems.push(`score ${result.score} != expected ${c.expected_score}`);
      }
      if (result.verdict !== c.expected_verdict) {
        expectationProblems.push(`verdict ${result.verdict} != expected ${c.expected_verdict}`);
      }
      if (!sameStringArray(codes, expectedCodes)) {
        expectationProblems.push(
          `findings [${codes.join(", ")}] != expected [${expectedCodes.join(", ")}]`
        );
      }

      const record = {
        run,
        case_id: c.id,
        kind: c.kind,
        filename: c.filename || null,
        url: c.url || null,
        sha256: fileHash, // files only; null for URLs
        score: result.score,
        verdict: result.verdict,
        findings: codes, // sorted finding codes
        findings_in_scanner_order: (result.findings || []).map((f) => f.code),
        expected_score: c.expected_score,
        expected_verdict: c.expected_verdict,
        expected_findings: expectedCodes,
        matches_expectation: expectationProblems.length === 0,
        expectation_mismatches: expectationProblems,
      };
      logLines.push(JSON.stringify(record));
      perCase[c.id] = perCase[c.id] || { id: c.id, kind: c.kind, expected: c };
      perCase[c.id][run] = record;
    }
  }

  fs.writeFileSync(LOG_PATH, logLines.join("\n") + "\n", "utf-8");

  // Compare A vs B and build the per-case report.
  const reportCases = [];
  const mismatches = [];
  let repeatableCount = 0;
  let expectationPassCount = 0;

  for (const c of cases) {
    const a = perCase[c.id].A;
    const b = perCase[c.id].B;
    const repeatable =
      a.score === b.score &&
      a.verdict === b.verdict &&
      sameStringArray(a.findings, b.findings);
    const expectationOk = a.matches_expectation && b.matches_expectation;
    if (repeatable) repeatableCount += 1;
    if (expectationOk) expectationPassCount += 1;

    const entry = {
      id: c.id,
      kind: c.kind,
      filename: c.filename || null,
      url: c.url || null,
      expected_score: c.expected_score,
      expected_verdict: c.expected_verdict,
      expected_findings: [...c.expected_findings].sort(),
      run_a: { score: a.score, verdict: a.verdict, findings: a.findings },
      run_b: { score: b.score, verdict: b.verdict, findings: b.findings },
      repeatable,
      matches_expectation: expectationOk,
      expectation_mismatches: [...new Set([...a.expectation_mismatches, ...b.expectation_mismatches])],
    };
    reportCases.push(entry);

    if (!repeatable) {
      mismatches.push(
        `${c.id}: REPEATABILITY MISMATCH — run A ${a.score}/${a.verdict} ` +
        `[${a.findings.join(", ")}] vs run B ${b.score}/${b.verdict} [${b.findings.join(", ")}]`
      );
    }
    if (!expectationOk) {
      mismatches.push(
        `${c.id}: EXPECTATION MISMATCH — expected ${c.expected_score}/${c.expected_verdict} ` +
        `[${[...c.expected_findings].sort().join(", ")}]; ` +
        `got run A ${a.score}/${a.verdict} [${a.findings.join(", ")}], ` +
        `run B ${b.score}/${b.verdict} [${b.findings.join(", ")}]`
      );
    }
  }

  const report = {
    name: "Domonique Shield — Phase 0 repeatability report",
    generated_at: new Date().toISOString(),
    frozen_scanner: "frozen/security-core.js",
    frozen_sha256: frozenHash,
    expected_frozen_sha256:
      "da7df05ea8323e5a5b8aff3653134f49d5fd7306ab244f2eedb9de3d91373518",
    frozen_hash_matches_manifest: frozenHash ===
      "da7df05ea8323e5a5b8aff3653134f49d5fd7306ab244f2eedb9de3d91373518",
    total_cases: cases.length,
    file_cases: cases.filter((c) => c.kind === "file").length,
    url_cases: cases.filter((c) => c.kind === "url").length,
    runs: ["A", "B"],
    log_lines: logLines.length,
    repeatable_cases: repeatableCount,
    repeatability_pass: repeatableCount === cases.length,
    expectation_pass_cases: expectationPassCount,
    expectation_fail_cases: cases.length - expectationPassCount,
    overall_pass: repeatableCount === cases.length && expectationPassCount === cases.length,
    mismatches,
    per_case: reportCases,
  };
  fs.writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2) + "\n", "utf-8");

  // Console summary table.
  console.log("Domonique Shield — Phase 0");
  console.log(`Frozen scanner SHA-256: ${frozenHash}`);
  console.log(`Cases: ${cases.length} (${report.file_cases} files, ${report.url_cases} URLs) x 2 runs = ${logLines.length} log lines`);
  console.log("");
  console.log("ID   kind  expected        run A           run B           repeat  expect");
  console.log("---  ----  --------------  --------------  --------------  ------  ------");
  for (const e of reportCases) {
    const exp = `${String(e.expected_score).padStart(3)} ${e.expected_verdict.padEnd(10)}`;
    const ra = `${String(e.run_a.score).padStart(3)} ${e.run_a.verdict.padEnd(10)}`;
    const rb = `${String(e.run_b.score).padStart(3)} ${e.run_b.verdict.padEnd(10)}`;
    console.log(
      `${e.id}  ${e.kind.padEnd(4)}  ${exp}  ${ra}  ${rb}  ${e.repeatable ? "yes" : "NO"}     ${e.matches_expectation ? "pass" : "FAIL"}`
    );
  }
  console.log("");
  console.log(`Repeatability: ${repeatableCount}/${cases.length} cases identical across runs A and B — ${report.repeatability_pass ? "PASS" : "FAIL"}`);
  console.log(`Expectations:  ${expectationPassCount}/${cases.length} cases match the manifest — ${expectationPassCount === cases.length ? "PASS" : "FAIL"}`);
  if (mismatches.length > 0) {
    console.log("");
    console.log("MISMATCHES (listed explicitly, expectations not adjusted):");
    for (const m of mismatches) console.log(`  - ${m}`);
  }
  console.log(`Overall Phase 0: ${report.overall_pass ? "PASS" : "FAIL"}`);
  console.log(`Log: ${LOG_PATH}`);
  console.log(`Report: ${REPORT_PATH}`);

  process.exitCode = report.overall_pass ? 0 : 1;
}

main();
