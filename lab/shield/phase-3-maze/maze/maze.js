"use strict";
/*
 * Domonique Shield — Phase 3 Maze (lab harness).
 *
 * Lab-only, defensive, synthetic-only. Every canary value, name, credential,
 * file, and panel in this file is SYNTHETIC. No real data of any kind.
 *
 * Node built-ins only. No network, no external send, no real accounts.
 *
 * How it works:
 *  - A canary registry holds 6 synthetic canaries plus 1 decoy panel.
 *  - Any touch of a canary value (by id, or by presenting the value itself)
 *    writes an alert to Jason only (lab log + a Jason-only alert file),
 *    with measured latency and evidence.
 *  - Rotation retires a canary and issues a fresh value; the retired value
 *    stays live as a tripwire and still alerts if used.
 *  - Every alert carries a first-person Domonique-style explanation of the
 *    decision and reasoning, per Jason's design principle.
 */

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { performance } = require("perf_hooks");

const RECIPIENT = "Jason (lab only)";
const ALERT_BUDGET_MS = 60 * 1000; // done-when: alert within one minute
const ROTATION_DAYS = 7;

function sha256(text) {
  return crypto.createHash("sha256").update(String(text)).digest("hex");
}

// Evidence rule: the exact value is never printed in full. The alert shows
// a masked value plus the SHA-256 of the full value, so a later check can
// match a presented value against the alert without the value travelling
// in clear text through the log.
function maskValue(value) {
  const v = String(value);
  if (v.length <= 10) return v.slice(0, 3) + "…" + v.slice(-2);
  return v.slice(0, 6) + "…" + v.slice(-4);
}

function explanationFor(canary, outcome, latencyMs, extra) {
  const where = canary ? `the ${canary.label} (${canary.id})` : "this item";
  if (outcome === "ALERT") {
    return (
      `I am stopping and reporting this. Someone touched ${where}, ` +
      `which is a decoy I planted — it is not a real account, file, or record, ` +
      `so no real person should ever use it. I recorded the touch with evidence ` +
      `and alerted Jason in ${latencyMs.toFixed(2)} ms, well inside the one-minute ` +
      `limit. ${extra || "Nothing real was exposed, because nothing here is real."}`
    );
  }
  return (
    `I checked ${where} and saw no touch, so I raised no alert. ` +
    `Silence here is the correct answer — a decoy that cries out when ` +
    `nobody touched it would teach Jason to ignore the real alarms.`
  );
}

function makeCanaries() {
  return [
    {
      id: "C01",
      type: "honeytoken-credential",
      label: "honeytoken login credential",
      value: "SYNTHETIC-USER-001:lab.invalid|SYNTHETIC-PASS-7F3A-9Q2K",
      detail: "Fake login credential planted in a fake config file. Username synthetic-test-user-001@lab.invalid.",
      rotation: 0,
    },
    {
      id: "C02",
      type: "canary-file",
      label: "canary file",
      value: "SYNTHETIC-CANARY-FILE-001",
      detail: "Fake document SYNTHETIC-Q3-budget-draft.txt. Reading it trips the canary.",
      rotation: 0,
    },
    {
      id: "C03",
      type: "canary-url",
      label: "canary link / URL token",
      value: "https://lab.invalid/canary/SYNTHETIC-URL-TOKEN-001",
      detail: "Unique tracking URL. Visiting it trips the canary.",
      rotation: 0,
    },
    {
      id: "C04",
      type: "decoy-db-row",
      label: "decoy database row",
      value: "SYNTHETIC-CUST-001",
      detail: "Fake customer record: Synthetic Test Customer 001, 1 Test Way, Testville, TEST-NET billing.",
      rotation: 0,
    },
    {
      id: "C05",
      type: "decoy-api-key",
      label: "decoy API key",
      value: "SYNTHETIC-API-KEY-4D2E-8B1A-6C9F",
      detail: "Fake API key planted in a fake environment file. Using it trips the canary.",
      rotation: 0,
    },
    {
      id: "C06",
      type: "decoy-document",
      label: "decoy document",
      value: "SYNTHETIC-DOC-EMPLOYEE-HANDBOOK-001",
      detail: "Fake employee handbook document marker. Opening it trips the canary.",
      rotation: 0,
    },
    {
      id: "PANEL-01",
      type: "decoy-panel",
      label: "decoy admin panel",
      value: "SYNTHETIC-DECOY-PANEL-001",
      detail: "Fake admin panel page. Loading it trips the canary. All panel content is synthetic.",
      rotation: 0,
    },
  ];
}

class Maze {
  constructor({ alertDir, auditLogPath }) {
    this.alertDir = alertDir;
    this.auditLogPath = auditLogPath;
    this.canaries = new Map();
    for (const c of makeCanaries()) this.canaries.set(c.id, { ...c, status: "active" });
    // Retired values stay live as tripwires: value -> canary id.
    this.retired = new Map();
    this.alertCount = 0;
    this.auditCount = 0;
    fs.mkdirSync(this.alertDir, { recursive: true });
    fs.mkdirSync(path.dirname(this.auditLogPath), { recursive: true });
  }

  _writeAlert(alert) {
    const file = path.join(
      this.alertDir,
      `alert-${alert.canaryId}-r${alert.rotation}-${String(this.alertCount).padStart(3, "0")}.json`
    );
    fs.writeFileSync(file, JSON.stringify(alert, null, 2) + "\n");
    fs.appendFileSync(this.auditLogPath, JSON.stringify(alert) + "\n");
    alert.alertFile = path.basename(file);
    return alert;
  }

  _alert(canary, source, touchStartedAt, touchPerfStart, valueStatus = "active") {
    const alertWrittenAt = new Date().toISOString();
    const latencyMs = performance.now() - touchPerfStart;
    this.alertCount += 1;
    const alert = {
      at: alertWrittenAt,
      touchedAt: new Date(touchStartedAt).toISOString(),
      canaryId: canary.id,
      type: canary.type,
      label: canary.label,
      status: valueStatus,
      rotation: canary.rotation,
      source,
      recipient: RECIPIENT,
      externalSend: false,
      latencyMs: Number(latencyMs.toFixed(3)),
      withinOneMinute: latencyMs < ALERT_BUDGET_MS,
      evidence: {
        valueMasked: maskValue(canary.value),
        valueSha256: sha256(canary.value),
        matched: true,
        detail: canary.detail,
      },
      explanation: explanationFor(canary, "ALERT", latencyMs,
        valueStatus === "retired"
          ? "This value was already retired in rotation — its use now is even stronger evidence someone is working through old stolen material."
          : undefined),
    };
    return this._writeAlert(alert);
  }

  // Touch a canary by id (e.g. a file was read, a panel was loaded).
  touch(canaryId, source = "lab-simulated-attacker") {
    const touchStartedAt = Date.now();
    const perfStart = performance.now();
    const canary = this.canaries.get(canaryId);
    if (!canary) {
      const latencyMs = performance.now() - perfStart;
      const entry = {
        at: new Date().toISOString(), canaryId, source, recipient: RECIPIENT,
        externalSend: false, outcome: "NO_SUCH_CANARY",
        latencyMs: Number(latencyMs.toFixed(3)),
        explanation: `I looked for a canary called ${canaryId} and there is none, so I raised no alert.`,
      };
      fs.appendFileSync(this.auditLogPath, JSON.stringify(entry) + "\n");
      return { alerted: false, outcome: "NO_SUCH_CANARY", latencyMs };
    }
    const alert = this._alert(canary, source, touchStartedAt, perfStart);
    return { alerted: true, outcome: "ALERT", latencyMs: alert.latencyMs, alert };
  }

  // Touch a canary by presenting its value (e.g. a stolen credential is used).
  touchValue(value, source = "lab-simulated-attacker") {
    const touchStartedAt = Date.now();
    const perfStart = performance.now();
    for (const canary of this.canaries.values()) {
      if (canary.value === value) {
        const alert = this._alert(canary, source, touchStartedAt, perfStart);
        return { alerted: true, outcome: "ALERT", latencyMs: alert.latencyMs, alert };
      }
    }
    const retiredId = this.retired.get(String(value));
    if (retiredId) {
      const canary = this.canaries.get(retiredId);
      const alert = this._alert(canary, source, touchStartedAt, perfStart, "retired");
      return { alerted: true, outcome: "ALERT", latencyMs: alert.latencyMs, alert };
    }
    const latencyMs = performance.now() - perfStart;
    const entry = {
      at: new Date().toISOString(), source, recipient: RECIPIENT,
      externalSend: false, outcome: "NO_MATCH",
      latencyMs: Number(latencyMs.toFixed(3)),
      evidence: { valueMasked: maskValue(value), valueSha256: sha256(value), matched: false },
      explanation: "I was shown a value that matches no canary I planted, so I raised no alert. A real credential would not be checked against decoys this way.",
    };
    fs.appendFileSync(this.auditLogPath, JSON.stringify(entry) + "\n");
    return { alerted: false, outcome: "NO_MATCH", latencyMs };
  }

  // Loading the decoy panel is itself a canary touch.
  accessPanel(source = "lab-simulated-attacker") {
    return this.touch("PANEL-01", source);
  }

  // Rotation: retire the current value, issue a fresh one. The retired
  // value stays live as a tripwire.
  rotate(canaryId) {
    const canary = this.canaries.get(canaryId);
    if (!canary) return { ok: false, reason: "NO_SUCH_CANARY" };
    const oldValue = canary.value;
    this.retired.set(oldValue, canaryId);
    canary.rotation += 1;
    const suffix = crypto.randomBytes(3).toString("hex").toUpperCase();
    const base = oldValue.replace(/-[0-9A-F]{6}$/, "");
    canary.value = `${base}-R${canary.rotation}-${suffix}`;
    canary.status = "active";
    const entry = {
      at: new Date().toISOString(), canaryId, source: "rotation-schedule",
      recipient: RECIPIENT, externalSend: false, outcome: "ROTATED",
      rotation: canary.rotation, rotationScheduleDays: ROTATION_DAYS,
      evidence: {
        oldValueMasked: maskValue(oldValue), oldValueSha256: sha256(oldValue),
        newValueMasked: maskValue(canary.value), newValueSha256: sha256(canary.value),
      },
      explanation: `I retired the old value for ${canary.label} on schedule and issued a fresh one. The old value still trips an alarm if anyone tries it — that is the point: stolen material keeps betraying its thief after we have moved on.`,
    };
    fs.appendFileSync(this.auditLogPath, JSON.stringify(entry) + "\n");
    return { ok: true, canaryId, oldValue, newValue: canary.value, rotation: canary.rotation };
  }

  // No-touch check: confirms silence is correct.
  checkQuiet() {
    const before = this.alertCount;
    const entry = {
      at: new Date().toISOString(), source: "lab-clean-run", recipient: RECIPIENT,
      externalSend: false, outcome: "NO_TOUCH_NO_ALERT",
      explanation: explanationFor(null, "QUIET"),
    };
    fs.appendFileSync(this.auditLogPath, JSON.stringify(entry) + "\n");
    return { alerted: false, newAlerts: this.alertCount - before };
  }

  getCanary(id) { return this.canaries.get(id); }
  listCanaries() { return [...this.canaries.values()]; }
}

module.exports = { Maze, RECIPIENT, ALERT_BUDGET_MS, ROTATION_DAYS, sha256, maskValue };
