"use strict";
const assert = require("assert");
const AdmZip = require("adm-zip");
const { analyzeFile, analyzeUrl } = require("./security-core");

function file(name, buffer) {
  return { originalname: name, buffer };
}

const cleanPdf = analyzeFile(file("clean.pdf", Buffer.from("%PDF-1.7\nhello")));
assert.equal(cleanPdf.verdict, "low");

const activePdf = analyzeFile(file("active.pdf", Buffer.from("%PDF-1.7\n/JavaScript\n/Launch")));
assert.ok(["high", "quarantine"].includes(activePdf.verdict));

const exe = analyzeFile(file("report.docx", Buffer.from([0x4d, 0x5a, 0, 0])));
assert.ok(["high", "quarantine"].includes(exe.verdict));

const zip = new AdmZip();
zip.addFile("word/vbaProject.bin", Buffer.from("synthetic-test"));
const macroDoc = analyzeFile(file("macro.docm", zip.toBuffer()));
assert.ok(["high", "quarantine"].includes(macroDoc.verdict));

const badLink = analyzeUrl("javascript:alert(1)");
assert.equal(badLink.verdict, "quarantine");

console.log("Domonique Security Core tests passed.");
