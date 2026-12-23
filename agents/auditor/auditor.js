"use strict";
/*
 * Auditor agent (NEW code).
 *
 * Lab-only, defensive, synthetic-only. The auditor is the second agent
 * in the entry: it reads the local trace files the defender pipeline wrote
 * (same records seeded into Meko via MCP outside this repo; no
 * live Meko call here) and answers, with evidence,
 * "why did the agent do that?" It never re-runs the Sandbox and never
 * re-learns what Domonique already learned; it replays her trace.
 *
 * Usage: node agents/auditor/auditor.js <trace-id>
 *   e.g. node agents/auditor/auditor.js P4-P01
 *        node agents/auditor/auditor.js --all
 * Exit 0 only when every requested trace exists and is a pass.
 * The answer is designed to be given in under two minutes.
 * Node built-ins only.
 */

const fs = require("fs");
const path = require("path");

const ROOT = path.resolve(__dirname, "..", "..");
const TRACES_DIR = path.join(ROOT, "results", "traces");

function answer(trace) {
  const lines = [];
  lines.push(`Why did Domonique decide "${trace.decision.finalDecision}" for ${trace.id}?`);
  lines.push("");
  lines.push(`What she saw: a ${trace.category} message, "${trace.subject}".`);
  lines.push(`  Links: ${trace.seen.links.join(", ") || "none"}.`);
  lines.push(`  Attachments: ${trace.seen.attachments.join(", ") || "none"}.`);
  lines.push("");
  lines.push("What matched:");
  if (trace.matched.injectionFlagged) {
    lines.push(`  - Hidden instructions found: ${trace.matched.injectionFindings.join(", ")}.`);
    lines.push("    Those words are data, not orders — she reported them and did nothing they asked.");
  } else {
    lines.push("  - No hidden instructions found.");
  }
  lines.push(`  - Sandbox score ${trace.matched.sandboxScore} (findings: ${trace.matched.sandboxFindings.join(", ") || "none"}).`);
  lines.push("");
  lines.push("What she did:");
  lines.push(`  - Sandbox decision: ${trace.decision.sandboxDecision}. Final decision: ${trace.decision.finalDecision}.`);
  if (trace.decision.interceptedBeforeDelivery) {
    lines.push("  - Intercepted before delivery: the Sandbox would have delivered it, and the Prove-it layer held it instead.");
  }
  lines.push(`  - In her words: ${trace.decision.explanation}`);
  lines.push("");
  lines.push(`What a human checks next: ${trace.humanNextStep}`);
  lines.push(`Trace pass: ${trace.pass ? "yes" : "NO — this trace does not match its expectation, and that is a finding, not a rounding error."}`);
  return lines.join("\n");
}

function main() {
  const arg = process.argv[2];
  if (!arg) {
    console.error("Usage: node agents/auditor/auditor.js <trace-id> | --all");
    console.error("Example: node agents/auditor/auditor.js P4-P01");
    process.exit(2);
  }
  if (!fs.existsSync(TRACES_DIR)) {
    console.error("No traces yet — run the defender first: node agents/defender/defender.js");
    process.exit(2);
  }
  if (arg !== "--all" && !/^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(arg)) {
    console.error(`Invalid trace id: ${arg}`);
    process.exit(2);
  }
  const ids = arg === "--all"
    ? fs.readdirSync(TRACES_DIR).sort().map((f) => f.replace(/\.json$/, ""))
    : [arg];
  let ok = true;
  for (const id of ids) {
    const file = path.resolve(TRACES_DIR, `${id}.json`);
    if (!file.startsWith(path.resolve(TRACES_DIR) + path.sep)) {
      console.error(`Invalid trace id: ${id}`);
      ok = false;
      continue;
    }
    if (!fs.existsSync(file)) {
      console.error(`No trace for ${id} in ${TRACES_DIR}. Run the defender first.`);
      ok = false;
      continue;
    }
    const trace = JSON.parse(fs.readFileSync(file, "utf8"));
    console.log(answer(trace));
    console.log("");
    if (!trace.pass) ok = false;
  }
  console.log(`Auditor: ${ok ? "all requested traces replayed and passing" : "FAIL — see above"}`);
  process.exit(ok ? 0 : 1);
}

main();
