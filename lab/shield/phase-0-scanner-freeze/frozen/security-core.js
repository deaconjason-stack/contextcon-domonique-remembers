"use strict";
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const AdmZip = require("adm-zip");
const multer = require("multer");
const express = require("express");

const MAX_BYTES = 25 * 1024 * 1024;
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: MAX_BYTES, files: 1 } });

function hash(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}
function level(score) {
  if (score >= 80) return "quarantine";
  if (score >= 50) return "high";
  if (score >= 20) return "medium";
  return "low";
}
function finding(state, code, points, detail) {
  state.score = Math.min(100, state.score + points);
  state.findings.push({ code, detail });
}
function detect(buf) {
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) return "windows-executable";
  if (buf.subarray(0, 5).toString("ascii") === "%PDF-") return "pdf";
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b) return "zip-container";
  return "unknown";
}

function inspectPdf(buf, state) {
  const text = buf.toString("latin1");
  const rules = [
    ["/JavaScript", "PDF_ACTIVE_SCRIPT", 40, "PDF contains an active-script marker."],
    ["/Launch", "PDF_LAUNCH_ACTION", 60, "PDF contains a launch-action marker."],
    ["/OpenAction", "PDF_OPEN_ACTION", 25, "PDF contains an automatic open action."],
    ["/EmbeddedFile", "PDF_EMBEDDED_FILE", 35, "PDF contains an embedded-file marker."],
    ["/RichMedia", "PDF_RICH_MEDIA", 20, "PDF contains rich-media content."]
  ];
  for (const [needle, code, points, detail] of rules) {
    if (text.includes(needle)) finding(state, code, points, detail);
  }
}
function inspectZip(buf, state) {
  let zip;
  try { zip = new AdmZip(buf); }
  catch {
    finding(state, "CONTAINER_PARSE_ERROR", 25, "Archive/container could not be parsed safely.");
    return;
  }

  const entries = zip.getEntries();
  let expanded = 0;
  for (const entry of entries) {
    const name = entry.entryName.toLowerCase();
    expanded += Number(entry.header?.size || 0);

    if (name.endsWith("vbaproject.bin"))
      finding(state, "OFFICE_MACRO_PROJECT", 55, "Office VBA macro project detected.");
    if (name.includes("/activex/"))
      finding(state, "OFFICE_ACTIVEX", 45, "ActiveX content detected.");
    if (name.includes("/embeddings/"))
      finding(state, "OFFICE_EMBEDDED_OBJECT", 35, "Embedded Office object detected.");

    const entrySize = Number(entry.header?.size || 0);
    if ((name.endsWith(".rels") || name.endsWith(".xml")) && entrySize <= 1024 * 1024) {
      let text = "";
      try { text = entry.getData().toString("utf8"); } catch {}
      if (/TargetMode\s*=\s*["\']External["\']/i.test(text))
        finding(state, "OFFICE_EXTERNAL_CONTENT", 25, "Office document references external content.");
      if (/\b(DDEAUTO|DDE|INCLUDETEXT|INCLUDEPICTURE)\b/i.test(text))
        finding(state, "OFFICE_DYNAMIC_FIELD", 35, "Office document contains a dynamic field instruction.");
    }
  }

  if (entries.length > 1500 || expanded > 200 * 1024 * 1024)
    finding(state, "CONTAINER_EXPANSION_RISK", 65, "Archive expansion is unusually large.");
}
function analyzeFile(file) {
  const name = path.basename(String(file.originalname || "upload.bin"));
  const state = { score: 0, findings: [] };
  const type = detect(file.buffer);
  const ext = path.extname(name).toLowerCase();

  if (type === "windows-executable" && ![".exe", ".dll", ".scr", ".com", ".sys", ".cpl"].includes(ext))
    finding(state, "TYPE_MISMATCH_EXECUTABLE", 30, "Executable content is disguised with a non-executable filename.");
  if (type === "pdf" && ext && ext !== ".pdf")
    finding(state, "TYPE_MISMATCH_PDF", 20, "PDF content does not match the filename extension.");

  if (type === "windows-executable")
    finding(state, "EXECUTABLE_CONTENT", 70, "Windows executable content detected.");
  if (type === "pdf") inspectPdf(file.buffer, state);
  if (type === "zip-container") inspectZip(file.buffer, state);

  const score = state.score;
  return {
    name,
    size: file.buffer.length,
    sha256: hash(file.buffer),
    detectedType: type,
    score,
    verdict: level(score),
    findings: state.findings,
    policy: score >= 80 ? "block-and-quarantine" :
      score >= 50 ? "hold-for-review" :
      score >= 20 ? "warn-and-review" : "allow-with-standard-controls",
    note: "Static analysis reduces risk but cannot prove a file is safe."
  };
}
function analyzeUrl(raw) {
  const state = { score: 0, findings: [] };
  let url;
  try { url = new URL(String(raw)); }
  catch {
    finding(state, "INVALID_URL", 60, "URL could not be parsed.");
    return { url: String(raw), score: state.score, verdict: level(state.score), findings: state.findings };
  }

  if (!["http:", "https:"].includes(url.protocol))
    finding(state, "UNSAFE_URL_SCHEME", 80, "Only normal HTTP/HTTPS navigation is allowed.");
  if (url.username || url.password)
    finding(state, "URL_EMBEDDED_CREDENTIALS", 35, "URL embeds credentials.");
  if (/^xn--|\.xn--/i.test(url.hostname))
    finding(state, "URL_PUNYCODE", 20, "Hostname uses Punycode and should be verified.");
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(url.hostname))
    finding(state, "URL_IP_HOST", 20, "URL uses a raw IP address.");

  return { url: url.href, hostname: url.hostname, score: state.score,
    verdict: level(state.score), findings: state.findings,
    note: "Heuristic inspection only; destination content was not fetched." };
}
function recordAudit(result) {
  const record = {
    at: new Date().toISOString(),
    name: result.name,
    size: result.size,
    sha256: result.sha256,
    score: result.score,
    verdict: result.verdict,
    findingCodes: result.findings.map((f) => f.code)
  };
  fs.appendFile(path.join(__dirname, "security-audit.jsonl"), JSON.stringify(record) + "\n", () => {});
}

function mountSecurity(app) {
  const router = express.Router();

  router.get("/health", (_req, res) => {
    res.json({
      status: "ok",
      engine: "Domonique 2.0 Security Core",
      mode: "defensive-static-analysis",
      maxUploadMB: MAX_BYTES / 1024 / 1024
    });
  });

  router.post("/link", (req, res) => {
    const { url } = req.body || {};
    if (!url) return res.status(400).json({ error: "url is required" });
    return res.json(analyzeUrl(url));
  });
  router.post("/analyze", (req, res) => {
    upload.single("file")(req, res, (err) => {
      if (err) {
        const status = err.code === "LIMIT_FILE_SIZE" ? 413 : 400;
        return res.status(status).json({ error: err.message, code: err.code || "UPLOAD_ERROR" });
      }
      if (!req.file) return res.status(400).json({ error: "file is required" });

      try {
        const result = analyzeFile(req.file);
        recordAudit(result);
        return res.json(result);
      } catch (e) {
        return res.status(500).json({ error: "analysis failed", detail: e.message });
      }
    });
  });

  app.use("/security", router);
}

module.exports = { mountSecurity, analyzeFile, analyzeUrl };
