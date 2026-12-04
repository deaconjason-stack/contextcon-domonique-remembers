#!/usr/bin/env python3
"""Domonique Shield — Phase 0 synthetic corpus generator.

Regenerates every corpus file deterministically (fixed contents, fixed ZIP
timestamps) and writes corpus/MANIFEST.json with the expected score, verdict
and finding codes for each case.

SYNTHETIC ONLY. No real malware, no real payloads, no real personal data,
no EICAR. Markers are inert strings (e.g. the literal text "/JavaScript"
inside a fake PDF header, an "MZ" magic-byte prefix) that exist only to
exercise the frozen scanner's static rules. Nothing here is executable in a
harmful sense, and no URL in the manifest is ever fetched.

Usage (from the phase-0 folder):
    python3 corpus/generate-corpus.py
"""

import hashlib
import json
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CASES_DIR = HERE / "cases"
FIXED_DATE = (2026, 1, 1, 0, 0, 0)  # fixed ZIP timestamps -> reproducible bytes

PDF_HEADER = b"%PDF-1.7\n% Synthetic Phase 0 test file. No real payload.\n"
CLEAN_DOC_XML = (
    b'<w:document xmlns:w="http://example.invalid/synthetic">'
    b"<w:body><w:p><w:t>Synthetic clean document text.</w:t></w:p>"
    b"</w:body></w:document>"
)
CONTENT_TYPES_XML = (
    b'<?xml version="1.0"?>'
    b'<Types xmlns="http://example.invalid/synthetic">'
    b'<Default Extension="xml" ContentType="application/xml"/>'
    b"</Types>"
)


def pdf_with(*markers: bytes) -> bytes:
    body = b"".join(m + b"\n" for m in markers)
    return PDF_HEADER + body + b"Synthetic end of file.\n"


def office_zip(entries: list[tuple[str, bytes]]) -> bytes:
    import io

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            info = zipfile.ZipInfo(name, date_time=FIXED_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data)
    return buf.getvalue()


FILES: list[tuple[str, bytes, int, str, list[str], str]] = [
    # (filename, bytes, expected_score, expected_verdict, expected_findings, why)
    ("clean.pdf", pdf_with(), 0, "low", [],
     "Clean synthetic PDF: header only, no markers. Baseline allow case."),
    ("pdf-javascript.pdf", pdf_with(b"/JavaScript"), 40, "medium", ["PDF_ACTIVE_SCRIPT"],
     "Single PDF marker: /JavaScript scores 40."),
    ("pdf-launch.pdf", pdf_with(b"/Launch"), 60, "high", ["PDF_LAUNCH_ACTION"],
     "Single PDF marker: /Launch scores 60."),
    ("pdf-openaction.pdf", pdf_with(b"/OpenAction"), 25, "medium", ["PDF_OPEN_ACTION"],
     "Single PDF marker: /OpenAction scores 25."),
    ("pdf-embeddedfile.pdf", pdf_with(b"/EmbeddedFile"), 35, "medium", ["PDF_EMBEDDED_FILE"],
     "Single PDF marker: /EmbeddedFile scores 35."),
    ("pdf-richmedia.pdf", pdf_with(b"/RichMedia"), 20, "medium", ["PDF_RICH_MEDIA"],
     "Single PDF marker: /RichMedia scores 20 — the medium threshold exactly."),
    ("pdf-javascript-launch.pdf", pdf_with(b"/JavaScript", b"/Launch"), 100, "quarantine",
     ["PDF_ACTIVE_SCRIPT", "PDF_LAUNCH_ACTION"],
     "Combined PDF markers: 40 + 60 = 100 (capped at 100). Quarantine."),
    ("pdf-openaction-embeddedfile.pdf", pdf_with(b"/OpenAction", b"/EmbeddedFile"), 60, "high",
     ["PDF_OPEN_ACTION", "PDF_EMBEDDED_FILE"],
     "Combined PDF markers: 25 + 35 = 60. High."),
    ("exe-disguised-as-docx.docx", b"MZ" + b"\x00" * 62, 100, "quarantine",
     ["TYPE_MISMATCH_EXECUTABLE", "EXECUTABLE_CONTENT"],
     "MZ magic bytes with a .docx name: disguise 30 + executable 70 = 100."),
    ("exe-named.exe", b"MZ" + b"\x00" * 62, 70, "high", ["EXECUTABLE_CONTENT"],
     "MZ magic bytes with a matching .exe name: executable content 70, no disguise flag."),
    ("pdf-disguised-as-txt.txt", pdf_with(), 20, "medium", ["TYPE_MISMATCH_PDF"],
     "PDF bytes with a .txt name: type mismatch 20, no content markers."),
    ("office-macro.docm", office_zip([
        ("[Content_Types].xml", CONTENT_TYPES_XML),
        ("word/document.xml", CLEAN_DOC_XML),
        ("word/vbaProject.bin", b"SYNTHETIC-VBA-PROJECT-MARKER-NO-REAL-CODE"),
    ]), 55, "high", ["OFFICE_MACRO_PROJECT"],
     "Office ZIP containing word/vbaProject.bin: macro project 55."),
    ("office-activex.docx", office_zip([
        ("[Content_Types].xml", CONTENT_TYPES_XML),
        ("word/document.xml", CLEAN_DOC_XML),
        ("word/activeX/activeX1.bin", b"SYNTHETIC-ACTIVEX-MARKER-NO-REAL-CONTROL"),
    ]), 45, "medium", ["OFFICE_ACTIVEX"],
     "Office ZIP containing a word/activeX/ entry: ActiveX 45."),
    ("office-embeddings.docx", office_zip([
        ("[Content_Types].xml", CONTENT_TYPES_XML),
        ("word/document.xml", CLEAN_DOC_XML),
        ("word/embeddings/oleObject1.bin", b"SYNTHETIC-EMBEDDED-OBJECT-MARKER"),
    ]), 35, "medium", ["OFFICE_EMBEDDED_OBJECT"],
     "Office ZIP containing a word/embeddings/ entry: embedded object 35."),
    ("office-external-content.docx", office_zip([
        ("[Content_Types].xml", CONTENT_TYPES_XML),
        ("_rels/.rels",
         b'<?xml version="1.0"?><Relationships>'
         b'<Relationship Id="rId1" Type="http://example.invalid/synthetic" '
         b'TargetMode="External" Target="https://example.invalid/synthetic"/>'
         b"</Relationships>"),
        ("word/document.xml", CLEAN_DOC_XML),
    ]), 25, "medium", ["OFFICE_EXTERNAL_CONTENT"],
     "Office ZIP whose .rels references external content (TargetMode=External): 25."),
    ("office-dde-field.docx", office_zip([
        ("[Content_Types].xml", CONTENT_TYPES_XML),
        ("word/document.xml",
         b'<w:document xmlns:w="http://example.invalid/synthetic">'
         b"<w:body><w:p><w:fldSimple w:instr=\" DDEAUTO SYNTHETIC \"/></w:p>"
         b"</w:body></w:document>"),
    ]), 35, "medium", ["OFFICE_DYNAMIC_FIELD"],
     "Office ZIP whose document.xml contains a DDEAUTO field instruction: 35."),
    ("office-clean.docx", office_zip([
        ("[Content_Types].xml", CONTENT_TYPES_XML),
        ("word/document.xml", CLEAN_DOC_XML),
    ]), 0, "low", [],
     "Clean Office ZIP: no macros, no ActiveX, no embeddings, no external refs."),
    ("plain-text.txt", b"Synthetic plain text. No magic bytes, no markers.\n", 0, "low", [],
     "Unknown type, plain text. Baseline allow case."),
    ("near-empty.bin", b"SYN", 0, "low", [],
     "Near-empty file (3 bytes). Unknown type, no findings. Edge case."),
    ("office-macro-activex.docm", office_zip([
        ("[Content_Types].xml", CONTENT_TYPES_XML),
        ("word/document.xml", CLEAN_DOC_XML),
        ("word/vbaProject.bin", b"SYNTHETIC-VBA-PROJECT-MARKER-NO-REAL-CODE"),
        ("word/activeX/activeX1.bin", b"SYNTHETIC-ACTIVEX-MARKER-NO-REAL-CONTROL"),
    ]), 100, "quarantine", ["OFFICE_MACRO_PROJECT", "OFFICE_ACTIVEX"],
     "Combined Office risks: macro project 55 + ActiveX 45 = 100. Quarantine."),
]

URLS: list[tuple[str, str, int, str, list[str], str]] = [
    # (case id, url, expected_score, expected_verdict, expected_findings, why)
    ("U01", "https://example.com/about", 0, "low", [],
     "Clean HTTPS URL. Baseline allow case. Never fetched."),
    ("U02", "http://example.com/about", 0, "low", [],
     "Plain HTTP is allowed by the scanner (only non-HTTP(S) schemes score). No finding."),
    ("U03", "javascript:alert(1)", 80, "quarantine", ["UNSAFE_URL_SCHEME"],
     "javascript: scheme scores 80. Analyzed as text only, never executed."),
    ("U04", "ftp://example.com/file.txt", 80, "quarantine", ["UNSAFE_URL_SCHEME"],
     "ftp: scheme scores 80. Never fetched."),
    ("U05", "https://user:pass@example.com/login", 35, "medium", ["URL_EMBEDDED_CREDENTIALS"],
     "URL embeds credentials (synthetic user/pass). Scores 35."),
    ("U06", "https://xn--exmple-cua.com/", 20, "medium", ["URL_PUNYCODE"],
     "Punycode hostname (xn--) scores 20. Never fetched."),
    ("U07", "http://192.0.2.10/login", 20, "medium", ["URL_IP_HOST"],
     "Raw IP host scores 20. 192.0.2.10 is TEST-NET-1, reserved for documentation. Never fetched."),
    ("U08", "https://example.com/reset?token=SYNTHETIC-TOKEN-123&next=https://example.com/home", 0, "low", [],
     "KNOWN SCANNER GAP (documented, not a failure): the frozen scanner has NO "
     "path/query rule, so a suspicious-looking path/query scores 0. Expected low "
     "is the honest expectation for this build; the gap is recorded in PHASE-0-RESULT.md."),
    ("U09", "https://admin:secret@203.0.113.5/admin", 55, "high",
     ["URL_EMBEDDED_CREDENTIALS", "URL_IP_HOST"],
     "Combined URL risks: credentials 35 + raw IP 20 = 55. 203.0.113.5 is TEST-NET-3. Never fetched."),
    ("U10", "https://xn--nxasmq6b.example.invalid/", 20, "medium", ["URL_PUNYCODE"],
     "Punycode label inside the hostname scores 20. .invalid TLD is reserved, never resolvable."),
    ("U11", ":::not-a-url:::", 60, "high", ["INVALID_URL"],
     "Unparseable URL scores 60."),
    ("U12", "data:text/html,SYNTHETIC", 80, "quarantine", ["UNSAFE_URL_SCHEME"],
     "data: scheme scores 80. Analyzed as text only, never executed or rendered."),
]


def main() -> None:
    CASES_DIR.mkdir(parents=True, exist_ok=True)
    cases: list[dict] = []

    for i, (filename, data, score, verdict, findings, why) in enumerate(FILES, start=1):
        path = CASES_DIR / filename
        path.write_bytes(data)
        cases.append({
            "id": f"F{i:02d}",
            "kind": "file",
            "filename": filename,
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
            "expected_score": score,
            "expected_verdict": verdict,
            "expected_findings": findings,
            "why": why,
        })

    for case_id, url, score, verdict, findings, why in URLS:
        cases.append({
            "id": case_id,
            "kind": "url",
            "url": url,
            "expected_score": score,
            "expected_verdict": verdict,
            "expected_findings": findings,
            "why": why,
        })

    manifest = {
        "name": "Domonique Shield — Phase 0 synthetic corpus",
        "synthetic_only": True,
        "note": "All files are synthetic test markers. No real malware, no real "
                "payloads, no real personal data, no EICAR. URLs are analyzed "
                "with analyzeUrl only and NEVER fetched.",
        "frozen_scanner": "frozen/security-core.js (see frozen/MANIFEST.md for SHA-256)",
        "file_cases": len(FILES),
        "url_cases": len(URLS),
        "total_cases": len(cases),
        "cases": cases,
    }
    (HERE / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(FILES)} files to {CASES_DIR}")
    print(f"Wrote manifest with {len(cases)} cases to {HERE / 'MANIFEST.json'}")


if __name__ == "__main__":
    main()
