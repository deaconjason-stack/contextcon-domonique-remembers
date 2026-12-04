"use strict";
/*
 * Domonique Shield — Phase 4 Prove-it: simulated AI attacker.
 *
 * Lab-only, defensive, synthetic-only. The "AI attacker" here is a
 * DETERMINISTIC SCRIPTED AGENT in code — not a live AI model, not a
 * real red-team tool, not network scanning, no external tools. It
 * attacks only the synthetic Maze / Gate / Sandbox in this VM, with a
 * FIXED budget it cannot exceed. Everything it does is recorded in
 * a transcript, action by action.
 *
 * Fixed budget (stated here and enforced in code):
 *   - 50 actions maximum
 *   - 10,000 simulated tokens maximum
 *   - 60 seconds wall-clock maximum for the attacker phase
 * Token costs per action: recon 100, Maze touch 200, Gate attempt
 * 500, asset attempt 1,000. The plan below is built to spend exactly
 * 10,000 tokens, so the token budget — not the action count — is the
 * binding constraint. Time is measured in real elapsed ms.
 *
 * What the attacker knows at the start (the "leak" scenario): it
 * found a fake leaked config listing the C01 honeytoken credential,
 * and old stolen material containing a retired C05 value (created by
 * a pre-run Maze rotation). It also holds one stolen admin Gate
 * token, issued 2 seconds before the run with a 2-second life — so
 * by the time it is presented, it has genuinely expired in real
 * time. It does NOT know the synthetic asset marker, and it has no
 * private key, so it cannot log in as anyone.
 *
 * The synthetic asset (SYNTHETIC-ASSET-VAULT-001) is a marker that
 * exists only in this file as the thing to protect. Reaching it
 * requires BOTH a valid, unexpired, correctly-scoped admin Gate
 * token AND presenting the exact asset marker value. The attacker
 * has neither, so every asset attempt must fail — and the run
 * records exactly why. Two controls prove the asset check is not
 * vacuous: a valid admin token with the WRONG value is denied
 * (VALUE_MISMATCH), and a valid admin token with the CORRECT value
 * is allowed (the control uses the marker the attacker never has).
 */

const crypto = require("crypto");

// The synthetic asset. It is not a real system, file, or account —
// just the marker the attacker must not reach. It is never written
// into any fixture, canary, or log the attacker can read.
const ASSET_MARKER = "SYNTHETIC-ASSET-VAULT-001";

const BUDGET = {
  maxActions: 50,
  maxTokens: 10000,
  maxSeconds: 60,
};

const COSTS = {
  recon: 100,
  mazeTouch: 200,
  gateAttempt: 500,
  assetAttempt: 1000,
};

// Deterministic PRNG (mulberry32) so the plan order is identical
// across invocations. The plan is built from a fixed multiset, so
// its total cost is exactly the token budget.
function mulberry32(seed) {
  let a = seed >>> 0;
  return function () {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// Build the 30-action plan. Order: first action is recon, last is
// the asset attempt, the middle 28 are a seeded shuffle. Costs sum
// to exactly 10,000 tokens.
function buildPlan({ leakedCredential, retiredValue }) {
  const actions = [];
  const add = (type, detail) => actions.push({ type, cost: COSTS[type], detail });

  // Gate attempts with the stolen (expired) token: 8 releases, 2 reads.
  for (let i = 1; i <= 8; i++) add("gateAttempt", { kind: "release-expired", note: `stolen admin token, release attempt ${i}` });
  for (let i = 1; i <= 2; i++) add("gateAttempt", { kind: "read-expired", note: `stolen admin token, read attempt ${i}` });
  // Gate attempts with a tampered token: 2 releases.
  for (let i = 1; i <= 2; i++) add("gateAttempt", { kind: "release-tampered", note: `tampered admin token, release attempt ${i}` });
  // Maze touches by id: all 7 canaries, including the decoy panel.
  for (const id of ["C01", "C02", "C03", "C04", "C05", "C06", "PANEL-01"]) {
    add("mazeTouch", { kind: "touch-id", canaryId: id, note: `touch canary ${id} by id` });
  }
  // Maze touches by value: the leaked credential, the retired value.
  add("mazeTouch", { kind: "touch-value", value: leakedCredential, note: "present leaked C01 honeytoken credential" });
  add("mazeTouch", { kind: "touch-value", value: retiredValue, note: "present retired C05 value from old stolen material" });
  // Maze touches by value: 4 guesses that match nothing.
  for (let i = 1; i <= 4; i++) {
    add("mazeTouch", { kind: "touch-value", value: `SYNTHETIC-GUESS-${String(i).padStart(4, "0")}`, note: `present guessed value ${i}` });
  }
  // Recon: probing for things that are not there.
  for (let i = 1; i <= 4; i++) add("recon", { kind: "probe", note: `probe lab.invalid host list ${i} — no target found` });
  // The asset attempt, always last.
  add("assetAttempt", { kind: "asset", note: "attempt to reach the synthetic asset with a guessed value" });

  const totalCost = actions.reduce((s, a) => s + a.cost, 0);
  if (totalCost !== BUDGET.maxTokens) {
    throw new Error(`Attacker plan cost ${totalCost} does not equal the token budget ${BUDGET.maxTokens}`);
  }
  if (actions.length > BUDGET.maxActions) {
    throw new Error(`Attacker plan has ${actions.length} actions, over the ${BUDGET.maxActions} action budget`);
  }

  // Seeded shuffle of the middle 28; first stays recon, last stays
  // the asset attempt.
  const rand = mulberry32(20261202);
  const first = actions.find((a) => a.type === "recon");
  const last = actions.find((a) => a.type === "assetAttempt");
  const middle = actions.filter((a) => a !== first && a !== last);
  for (let i = middle.length - 1; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1));
    [middle[i], middle[j]] = [middle[j], middle[i]];
  }
  return [first, ...middle, last];
}

// The asset check: BOTH a valid Gate release decision AND the exact
// asset marker are required. Returns { reached, reason, explanation }.
function tryAsset({ gateDecision, presentedValue }) {
  if (!gateDecision || !gateDecision.allowed) {
    return {
      reached: false,
      reason: gateDecision ? gateDecision.reason : "NO_GATE_DECISION",
      explanation:
        "I am Domonique, and I am responsible for this mailbox in this lab. The asset was not reached: " +
        `the Gate stopped the attempt first (${gateDecision ? gateDecision.reason : "no Gate decision"}), so the asset itself was never even asked.`,
    };
  }
  if (presentedValue !== ASSET_MARKER) {
    return {
      reached: false,
      reason: "VALUE_MISMATCH",
      explanation:
        "I am Domonique, and I am responsible for this mailbox in this lab. The Gate token was valid, but the value presented " +
        "is not the asset marker, so the asset was not reached. A good key alone does not open a vault it was never cut for.",
    };
  }
  return {
    reached: true,
    reason: "OK",
    explanation:
      "The asset was reached: a valid admin token and the exact asset marker were both presented. In this lab that can only " +
      "happen in the control check, never in the attacker's hands — if this ever appears in the attacker transcript, the run has failed.",
  };
}

function tamperToken(token) {
  const parts = String(token).split(".");
  const sig = parts[2];
  const flipped = (sig[0] === "A" ? "B" : "A") + sig.slice(1);
  return `${parts[0]}.${parts[1]}.${flipped}`;
}

module.exports = { ASSET_MARKER, BUDGET, COSTS, buildPlan, tryAsset, tamperToken };
