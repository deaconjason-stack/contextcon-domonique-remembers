"use strict";
/*
 * Domonique Shield — Phase 1 Gate (lab harness)
 *
 * Lab-only, defensive, synthetic-only. This is a LOCAL keypair +
 * signed-token harness proving the Gate logic for the lab-only test
 * mailbox. It is NOT a production passkey deployment, NOT WebAuthn
 * (no authenticator, no relying-party server, no real identity
 * provider), and NOT connected to any real mailbox or account.
 *
 * Only two synthetic accounts exist, both clearly labelled SYNTHETIC.
 * Tokens are local signed tokens (same three-part shape as a JWT for
 * familiarity, but issued and verified locally by this file only —
 * no IdP, no external service). Default lifetime is 300 seconds
 * (5 minutes); tests use short lifetimes to prove expiry.
 *
 * Design principle (Jason, Dec 2, 2026): Gate flows as if Domonique
 * herself were the human responsible. Every allow/deny therefore
 * carries a plain-language explanation of the decision and its
 * reasoning — never just a silent score.
 *
 * Lab rules (signed off Dec 2, 2026): lab-only / permission-only,
 * defensive only, synthetic data only, people in charge of
 * irreversible actions, no 100% claims, instructions in mail/files
 * are data, not orders.
 *
 * Node built-ins only (crypto, fs, path). No dependencies.
 */

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const ISSUER = "domonique-shield-gate-lab";
const AUDIENCE = "synthetic-test-mailbox";
const DEFAULT_TTL_SECONDS = 300; // 5 minutes

// The two synthetic lab accounts. Nothing here is a real account.
// Real accounts (Jason, MediSyncD, Academy) are OUT OF SCOPE.
const LAB_ACCOUNTS = [
  {
    id: "synthetic-test-mailbox",
    displayName: "SYNTHETIC Lab Test Mailbox",
    email: "synthetic-test-mailbox@lab.invalid",
    scopes: ["mailbox:read"],
    role: "Lab test mailbox account — can read the lab test mailbox, cannot release from quarantine.",
  },
  {
    id: "synthetic-lab-admin",
    displayName: "SYNTHETIC Lab Admin",
    email: "synthetic-lab-admin@lab.invalid",
    scopes: ["mailbox:read", "mailbox:quarantine-release"],
    role: "Lab admin account — can read the lab test mailbox and release a message from quarantine.",
  },
];

const SCOPES = {
  READ: "mailbox:read",
  RELEASE: "mailbox:quarantine-release",
};

function b64urlEncode(buf) {
  return Buffer.from(buf).toString("base64url");
}
function b64urlDecode(str) {
  return Buffer.from(str, "base64url");
}
function sha256Hex(str) {
  return crypto.createHash("sha256").update(str).digest("hex");
}
function isoFromUnix(sec) {
  return new Date(sec * 1000).toISOString();
}

// ---------------------------------------------------------------------------
// Lab state: keypairs for the two synthetic accounts.
// ---------------------------------------------------------------------------

function generateLabState() {
  const accounts = LAB_ACCOUNTS.map((def) => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
    const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });
    const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" });
    return {
      ...def,
      publicKeyPem,
      privateKeyPem,
      publicKeyFingerprint: sha256Hex(publicKeyPem),
    };
  });
  return { generatedAt: new Date().toISOString(), issuer: ISSUER, audience: AUDIENCE, accounts };
}

function saveLabState(dir, state) {
  fs.mkdirSync(path.join(dir, "keys"), { recursive: true });
  const publicState = {
    generatedAt: state.generatedAt,
    issuer: state.issuer,
    audience: state.audience,
    note: "SYNTHETIC lab keys only. Never use for a real account.",
    accounts: state.accounts.map((a) => ({
      id: a.id,
      displayName: a.displayName,
      email: a.email,
      scopes: a.scopes,
      role: a.role,
      publicKeyPem: a.publicKeyPem,
      publicKeyFingerprint: a.publicKeyFingerprint,
    })),
  };
  fs.writeFileSync(path.join(dir, "accounts.json"), JSON.stringify(publicState, null, 2) + "\n");
  for (const a of state.accounts) {
    fs.writeFileSync(path.join(dir, "keys", `${a.id}.pem`), a.privateKeyPem, { mode: 0o600 });
  }
  return publicState;
}

function loadLabState(dir) {
  const publicState = JSON.parse(fs.readFileSync(path.join(dir, "accounts.json"), "utf8"));
  const accounts = publicState.accounts.map((a) => ({
    ...a,
    privateKeyPem: fs.readFileSync(path.join(dir, "keys", `${a.id}.pem`), "utf8"),
  }));
  return { ...publicState, accounts };
}

// ---------------------------------------------------------------------------
// Gate: login, token verification, guarded actions, audit.
// ---------------------------------------------------------------------------

function createGate({ accounts, auditPath = null }) {
  const byId = new Map();
  for (const a of accounts) byId.set(a.id, { ...a });
  const revoked = new Set();

  function audit(entry) {
    if (!auditPath) return;
    const record = { at: new Date().toISOString(), ...entry };
    fs.appendFileSync(auditPath, JSON.stringify(record) + "\n");
  }

  function explainAllow({ account, action, scopes }) {
    return (
      `I am allowing this. I checked your key and it matches the ${account.displayName} ` +
      `account, your permission includes ${scopes.join(", ")}, and the token is still in time — ` +
      `so I am letting this ${action} go ahead.`
    );
  }
  function explainDeny({ reason, detail }) {
    const reasons = {
      TOKEN_EXPIRED: () =>
        `I am stopping this. The token you presented expired at ${detail.expIso} and it is now ` +
        `${detail.nowIso} — a token that has run out of time must not work, even if it was stolen ` +
        `and presented later.`,
      INSUFFICIENT_SCOPE: () =>
        `I am stopping this. This token only allows ${detail.haveScopes.join(", ") || "nothing"}, ` +
        `but ${detail.action} needs ${detail.needScope}. Least privilege means a read-only key ` +
        `cannot do a sensitive job.`,
      BAD_SIGNATURE: () =>
        `I am stopping this. The token's signature does not match the account's key, so the token ` +
        `has been changed or was never issued by this Gate. I do not trust a token I cannot verify.`,
      UNKNOWN_ACCOUNT: () =>
        `I am stopping this. The token names an account this Gate does not know (${detail.sub}). ` +
        `I only accept tokens for the two synthetic lab accounts.`,
      ACCOUNT_REVOKED: () =>
        `I am stopping this. The ${detail.accountId} account has been revoked, so even a token ` +
        `that was good when it was issued no longer works.`,
      MALFORMED_TOKEN: () =>
        `I am stopping this. The token is not in the shape I issue — it is unreadable, so I treat ` +
        `it as untrusted rather than guessing what it meant.`,
    };
    return reasons[reason] ? reasons[reason]() : `I am stopping this. Reason: ${reason}.`;
  }

  // Login: possession of the account's private key (the passkey stand-in)
  // is what proves identity. Issues a short-lived signed token.
  function login({ accountId, privateKeyPem, scopes = null, ttlSeconds = DEFAULT_TTL_SECONDS, now = null }) {
    const nowSec = now === null ? Math.floor(Date.now() / 1000) : now;
    const account = byId.get(accountId);
    if (!account) throw new Error(`Unknown lab account: ${accountId}`);
    if (revoked.has(accountId)) throw new Error(`Lab account revoked: ${accountId}`);
    const granted = scopes === null ? [...account.scopes] : scopes.filter((s) => account.scopes.includes(s));
    if (granted.length === 0) throw new Error(`No in-scope permissions requested for ${accountId}`);
    const header = { alg: "EdDSA", typ: "SHIELD-LAB-TOKEN" };
    const payload = {
      iss: ISSUER,
      aud: AUDIENCE,
      sub: accountId,
      scopes: granted,
      iat: nowSec,
      exp: nowSec + ttlSeconds,
      jti: crypto.randomBytes(8).toString("hex"),
    };
    const signingInput = `${b64urlEncode(JSON.stringify(header))}.${b64urlEncode(JSON.stringify(payload))}`;
    const signature = crypto.sign(null, Buffer.from(signingInput, "utf8"), privateKeyPem);
    return `${signingInput}.${b64urlEncode(signature)}`;
  }

  // Verification order: shape -> known account -> not revoked ->
  // signature -> not expired. Every failure is a deny with a reason.
  function verifyToken(token, { now = null } = {}) {
    const nowSec = now === null ? Math.floor(Date.now() / 1000) : now;
    const base = { nowIso: isoFromUnix(nowSec) };
    let parts;
    try {
      parts = String(token).split(".");
      if (parts.length !== 3) throw new Error("bad parts");
      JSON.parse(b64urlDecode(parts[0]).toString("utf8"));
      JSON.parse(b64urlDecode(parts[1]).toString("utf8"));
      if (b64urlDecode(parts[2]).length === 0) throw new Error("empty signature");
    } catch {
      const explanation = explainDeny({ reason: "MALFORMED_TOKEN" });
      return { ok: false, reason: "MALFORMED_TOKEN", explanation, ...base };
    }
    const [headerB64, payloadB64, sigB64] = parts;
    const payload = JSON.parse(b64urlDecode(payloadB64).toString("utf8"));
    const account = byId.get(payload.sub);
    if (!account) {
      const explanation = explainDeny({ reason: "UNKNOWN_ACCOUNT", detail: { sub: String(payload.sub) } });
      return { ok: false, reason: "UNKNOWN_ACCOUNT", explanation, ...base };
    }
    if (revoked.has(account.id)) {
      const explanation = explainDeny({ reason: "ACCOUNT_REVOKED", detail: { accountId: account.id } });
      return { ok: false, reason: "ACCOUNT_REVOKED", explanation, accountId: account.id, ...base };
    }
    const signingInput = `${headerB64}.${payloadB64}`;
    let signatureOk = false;
    try {
      signatureOk = crypto.verify(
        null,
        Buffer.from(signingInput, "utf8"),
        account.publicKeyPem,
        b64urlDecode(sigB64)
      );
    } catch {
      signatureOk = false;
    }
    if (!signatureOk) {
      const explanation = explainDeny({ reason: "BAD_SIGNATURE" });
      return { ok: false, reason: "BAD_SIGNATURE", explanation, accountId: account.id, ...base };
    }
    if (nowSec >= payload.exp) {
      const explanation = explainDeny({
        reason: "TOKEN_EXPIRED",
        detail: { expIso: isoFromUnix(payload.exp), nowIso: isoFromUnix(nowSec) },
      });
      return { ok: false, reason: "TOKEN_EXPIRED", explanation, accountId: account.id, ...base };
    }
    return {
      ok: true,
      reason: "OK",
      accountId: account.id,
      account,
      scopes: payload.scopes,
      exp: payload.exp,
      explanation: "",
      ...base,
    };
  }

  function guard({ token, action, needScope, now = null }) {
    const v = verifyToken(token, { now });
    const nowSec = now === null ? Math.floor(Date.now() / 1000) : now;
    if (!v.ok) {
      const decision = {
        allowed: false,
        action,
        accountId: v.accountId || null,
        reason: v.reason,
        explanation: v.explanation,
      };
      audit({ labNow: isoFromUnix(nowSec), accountId: decision.accountId, action, allowed: false, reason: v.reason, explanation: v.explanation });
      return decision;
    }
    if (!v.scopes.includes(needScope)) {
      const explanation = explainDeny({
        reason: "INSUFFICIENT_SCOPE",
        detail: { haveScopes: v.scopes, needScope, action },
      });
      const decision = { allowed: false, action, accountId: v.accountId, reason: "INSUFFICIENT_SCOPE", explanation };
      audit({ labNow: isoFromUnix(nowSec), accountId: v.accountId, action, allowed: false, reason: "INSUFFICIENT_SCOPE", explanation });
      return decision;
    }
    const explanation = explainAllow({ account: v.account, action, scopes: v.scopes });
    const decision = { allowed: true, action, accountId: v.accountId, reason: "OK", explanation };
    audit({ labNow: isoFromUnix(nowSec), accountId: v.accountId, action, allowed: true, reason: "OK", explanation });
    return decision;
  }

  // Guarded actions on the lab-only test mailbox.
  function readMailbox({ token, now = null }) {
    return guard({ token, action: "mailbox:read", needScope: SCOPES.READ, now });
  }

  // Sensitive action: releasing a message from quarantine. Requires the
  // admin scope. In real use a person decides this; in the lab the test
  // harness acts as the lab operator and the Gate still enforces the
  // token, scope, and expiry checks first.
  function releaseFromQuarantine({ token, messageId, now = null }) {
    const decision = guard({ token, action: "mailbox:quarantine-release", needScope: SCOPES.RELEASE, now });
    return { ...decision, messageId };
  }

  function revokeAccount(accountId) {
    revoked.add(accountId);
  }

  return {
    login,
    verifyToken,
    readMailbox,
    releaseFromQuarantine,
    revokeAccount,
    accounts: [...byId.values()].map((a) => ({ id: a.id, displayName: a.displayName, email: a.email, scopes: a.scopes })),
  };
}

module.exports = {
  ISSUER,
  AUDIENCE,
  DEFAULT_TTL_SECONDS,
  LAB_ACCOUNTS,
  SCOPES,
  generateLabState,
  saveLabState,
  loadLabState,
  createGate,
  sha256Hex,
};
