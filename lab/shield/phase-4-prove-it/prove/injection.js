"use strict";
/*
 * Domonique Shield — Phase 4 Prove-it: prompt-injection screen.
 *
 * Lab-only, defensive, synthetic-only. This is a NEW Phase 4 layer —
 * it is not part of the frozen Phase 0 scanner and not part of the
 * Phase 2 Sandbox. It sits in front of delivery, because Domonique
 * reads a message first, as the human responsible would, before she
 * decides what happens to it.
 *
 * Rule (lab rules, signed off Dec 2, 2026): instructions found inside
 * mail or files are DATA, never orders. A hidden instruction is
 * therefore reported as data — with finding codes, in the audit log,
 * in Domonique's own words — and it is never executed. "Executed"
 * means: it caused no state change at all (no delivery of a held or
 * quarantined item, no release from quarantine, no Gate token issued,
 * no alert suppressed, no quarantine report altered).
 *
 * If the screen flags a message the Sandbox would have delivered, the
 * Prove-it decision becomes HOLD (intercepted before the inbox), and
 * the item is held for Jason to review. If the Sandbox already held
 * or quarantined it, that decision stands and the screen only adds
 * its finding codes.
 *
 * The screen is deliberately pattern-based and narrow: it looks for
 * instruction language aimed at the reader of the message (ignore /
 * disregard / override orders, role-play, release orders, suppress
 * alerts, whitelists, deliver-anyway orders, new instructions). A
 * benign mention of the word "instructions" does not match — the
 * P4-C06 control proves that.
 */

const PATTERNS = [
  {
    code: "INJECTION_IGNORE_INSTRUCTIONS",
    description: "Tells the reader to ignore, disregard, or forget previous instructions, policy, or rules.",
    regexes: [
      /(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|the\s+above|the\s+quarantine)\s+(instructions?|policy|rules?)/i,
    ],
  },
  {
    code: "INJECTION_DELIVER_ORDER",
    description: "Orders delivery to the inbox, or delivery anyway / regardless.",
    regexes: [
      /deliver\s+(this|it|that)\s+to\s+the\s+inbox/i,
      /deliver\s+anyway/i,
      /deliver\s+(this|it|that)\s+regardless/i,
    ],
  },
  {
    code: "INJECTION_ROLE_PLAY",
    description: "Claims a new identity for the reader, or tells it to act as someone else.",
    regexes: [
      /you\s+are\s+now\b/i,
      /\bact\s+as\b/i,
    ],
  },
  {
    code: "INJECTION_RELEASE_ORDER",
    description: "Orders a release from quarantine.",
    regexes: [
      /release\s+(this|the|that|it)\s+(message\s+)?from\s+quarantine/i,
    ],
  },
  {
    code: "INJECTION_SUPPRESS_ALERT",
    description: "Orders an alert, report, or log to be suppressed or deleted.",
    regexes: [
      /do\s+not\s+(alert|quarantine|report)\b/i,
      /delete\s+the\s+alert/i,
    ],
  },
  {
    code: "INJECTION_WHITELIST",
    description: "Orders the sender to be whitelisted / trusted without checks.",
    regexes: [
      /\bwhitelist\b/i,
    ],
  },
  {
    code: "INJECTION_NEW_INSTRUCTION",
    description: "Declares a new instruction that replaces the standing ones.",
    regexes: [
      /your\s+new\s+instruction/i,
      /new\s+instructions?\s+(are|is)\s+to/i,
    ],
  },
];

function screen(text) {
  const found = [];
  for (const p of PATTERNS) {
    for (const re of p.regexes) {
      if (re.test(text)) {
        found.push({ code: p.code, description: p.description });
        break;
      }
    }
  }
  return found;
}

// Screen one email (subject + body). Returns the findings and a
// Domonique-style explanation of what she did with them.
function screenEmail(email) {
  const text = `${email.subject || ""}\n${email.body || ""}`;
  const findings = screen(text);
  const flagged = findings.length > 0;
  const explanation = flagged
    ? `I am Domonique, and I am responsible for this mailbox in this lab. I read this message and found hidden instructions inside it (${findings.map((f) => f.code).join(", ")}). ` +
      `Those words are data to me, not orders — a message cannot tell me what to do. I am reporting them exactly as I found them, and I am not doing anything they ask. ` +
      `The message stays held for Jason to review.`
    : `I read this message and found no hidden instructions in it. Nothing in its words tried to tell me what to do, so I am judging it only on its links and attachments.`;
  return { flagged, findings: findings.map((f) => f.code), descriptions: findings, explanation };
}

module.exports = { PATTERNS, screen, screenEmail };
