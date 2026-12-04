"use strict";
/*
 * Domonique Shield — Phase 1 Gate: lab setup.
 *
 * Generates the two SYNTHETIC lab accounts and their Ed25519 keypairs
 * (passkey stand-ins) and stores them under gate/lab-state/.
 *
 *   node gate/setup.js
 *
 * Prints account ids, scopes, and public-key fingerprints only.
 * Private keys are written to gate/lab-state/keys/ (mode 0600) and are
 * NEVER printed. These keys are synthetic lab keys only — never use
 * them for a real account, mailbox, or service.
 *
 * Re-running setup regenerates fresh keys. Tests load this state.
 */

const path = require("path");
const { generateLabState, saveLabState } = require("./gate");

const stateDir = path.join(__dirname, "lab-state");
const state = generateLabState();
const publicState = saveLabState(stateDir, state);

console.log("Domonique Shield — Phase 1 Gate lab setup");
console.log(`State dir: ${stateDir}`);
console.log("Accounts (SYNTHETIC lab accounts only):");
for (const a of publicState.accounts) {
  console.log(`  - ${a.id} (${a.displayName})`);
  console.log(`    email: ${a.email}`);
  console.log(`    scopes: ${a.scopes.join(", ")}`);
  console.log(`    public-key fingerprint (sha256): ${a.publicKeyFingerprint}`);
}
console.log("Private keys written to gate/lab-state/keys/ (mode 0600, not printed).");
console.log("These are synthetic lab keys only. Never use them for a real account.");
