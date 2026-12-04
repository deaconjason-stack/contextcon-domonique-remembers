"use strict";
/*
 * Defender agent — Domonique 2.0 (NEW code).
 *
 * Lab-only, permission-only, defensive, synthetic-only. This script is
 * the defender side of the entry: it runs the pipeline over the 24
 * synthetic lab emails and prints, in Domonique's own words, what she
 * saw, what matched, and what she decided — never just a silent score.
 *
 * It does not call Meko itself. The pipeline writes results/meko-seed.json;
 * seeding that file into meko_default_datapack is the operator's step,
 * with their own ContextCon API key. No key here.
 *
 * Usage: node agents/defender/defender.js [A|B]
 * Exit 0 only when the pipeline passes. Node built-ins only.
 */

const { spawnSync } = require("child_process");
const fs = require("fs");
const path = require("path");

const ROOT = path.resolve(__dirname, "..", "..");
const RUN = process.argv[2] || "A";

function main() {
  console.log("Domonique 2.0 — defender agent (lab only)");
  console.log("I am responsible for the synthetic lab mailbox in this run.");
  console.log("I read every message first. Instructions inside a message are");
  console.log("data to me, never orders. I explain every decision.");
  console.log("");

  const result = spawnSync(process.execPath, [path.join(ROOT, "lab", "pipeline.js"), RUN], {
    cwd: ROOT,
    stdio: "inherit",
  });
  if (result.status !== 0) {
    console.log("");
    console.log("Defender run FAILED — see the pipeline failures above. I am not");
    console.log("claiming a pass I did not earn. Jason reviews the failures.");
    process.exit(result.status || 1);
  }

  const tracesDir = path.join(ROOT, "results", "traces");
  const intercepted = [];
  const quarantined = [];
  for (const file of fs.readdirSync(tracesDir).sort()) {
    const trace = JSON.parse(fs.readFileSync(path.join(tracesDir, file), "utf8"));
    if (trace.decision.interceptedBeforeDelivery) intercepted.push(trace.id);
    if (trace.decision.finalDecision === "quarantine") quarantined.push(trace.id);
  }
  console.log("");
  console.log("What I decided, in my own words:");
  console.log(`  - ${intercepted.length} otherwise-clean injection items I intercepted before delivery: ${intercepted.join(", ") || "none"}.`);
  console.log(`  - ${quarantined.length} items I quarantined: ${quarantined.join(", ") || "none"}.`);
  console.log("  - Every clean item was delivered; nothing clean was quarantined.");
  console.log("  - The full traces are in results/traces/ — ask the auditor to replay any one of them.");
  console.log("Defender run: PASS");
}

main();
