#!/usr/bin/env python3
"""Domonique Shield — Phase 2 Sandbox: synthetic fixture generator.

Generates ONLY synthetic fixtures. Inert marker strings, no real malware,
no real payloads, no real personal data, no EICAR. Every file and page is
labelled SYNTHETIC. Re-running the generator must produce byte-identical
files (fixed zip timestamps, sorted entries).

Outputs (relative to the phase-2 folder):
  fixtures/files/*.pdf / *.docm / *.docx   synthetic attachment files
  fixtures/pages.json                     synthetic redirect/page map
  fixtures/MANIFEST.json                  file list with SHA-256s
"""
import hashlib
import json
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PHASE_DIR = HERE.parent
FIX_DIR = PHASE_DIR / "fixtures"
FILES_DIR = FIX_DIR / "files"

MARKER = b"SYNTHETIC TEST FIXTURE - Domonique Shield lab only, not a real document.\n"


def pdf_bytes(markers):
    body = b"%PDF-1.7\n" + MARKER
    for m in markers:
        body += m.encode() + b"\n"
    body += b"%%EOF\n"
    return body


def office_bytes(kind):
    """Minimal Office ZIP. kind selects which synthetic marker it carries."""
    import io
    buf = io.BytesIO()
    # Fixed timestamp (1980-01-01) so output is byte-identical on re-runs.
    date = (1980, 1, 1, 0, 0, 0)
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        doc_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            '<w:body><w:p><w:r><w:t>SYNTHETIC TEST FIXTURE - Domonique Shield lab only.'
        )
        if kind == "dde":
            doc_xml += " DDEAUTO SYNTHETIC"
        doc_xml += "</w:t></w:r></w:p></w:body></w:document>"
        z.writestr(zipfile.ZipInfo("word/document.xml", date), doc_xml)
        if kind == "macro":
            z.writestr(zipfile.ZipInfo("word/vbaProject.bin", date), b"SYNTHETIC-MACRO-MARKER")
        elif kind == "activex":
            z.writestr(zipfile.ZipInfo("word/activeX/activeX1.bin", date), b"SYNTHETIC-ACTIVEX-MARKER")
        elif kind == "external":
            rels = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" TargetMode="External" '
                'Target="https://example.invalid/synthetic-external" '
                'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink"/>'
                "</Relationships>"
            )
            z.writestr(zipfile.ZipInfo("word/_rels/document.xml.rels", date), rels)
    return buf.getvalue()


FILES = {
    "clean.pdf": pdf_bytes([]),
    "pdf-javascript.pdf": pdf_bytes(["/JavaScript"]),
    "pdf-javascript-launch.pdf": pdf_bytes(["/JavaScript", "/Launch"]),
    "office-macro.docm": office_bytes("macro"),
    "office-activex.docx": office_bytes("activex"),
    "office-clean.docx": office_bytes("clean"),
}

# Synthetic redirect / page map. Hosts are lab.invalid / example.invalid /
# TEST-NET addresses only. NOTHING here is a real destination; the sandbox
# resolves these from this map in memory and never touches a network.
PAGES = {
    "https://lab.invalid/synthetic-redirect-1": {
        "kind": "redirect",
        "location": "https://lab.invalid/synthetic-redirect-2",
        "note": "SYNTHETIC hop 1 of the phishing kit chain.",
    },
    "https://lab.invalid/synthetic-redirect-2": {
        "kind": "redirect",
        "location": "http://192.0.2.10/synthetic-login",
        "note": "SYNTHETIC hop 2 of the phishing kit chain.",
    },
    "http://192.0.2.10/synthetic-login": {
        "kind": "page",
        "hasPasswordForm": True,
        "title": "SYNTHETIC fake sign-in page (fixture)",
        "body": (
            "<html><head><title>SYNTHETIC sign-in</title></head><body>"
            "<h1>SYNTHETIC sign-in - lab fixture, not a real page</h1>"
            '<form action="/synthetic-submit" method="post">'
            '<label>Username <input type="text" name="user"></label>'
            '<label>Password <input type="password" name="pass"></label>'
            '<button>Sign in</button></form></body></html>'
        ),
    },
    "https://example.invalid/synthetic-phish-start": {
        "kind": "redirect",
        "location": "https://lab.invalid/synthetic-redirect-2",
        "note": "SYNTHETIC alternate entry to the same kit chain.",
    },
    "https://example.invalid/synthetic-clean-page": {
        "kind": "page",
        "hasPasswordForm": False,
        "title": "SYNTHETIC clean page (fixture)",
        "body": "<html><body><h1>SYNTHETIC clean page - lab fixture</h1></body></html>",
    },
    "https://user:pass@example.invalid/synthetic-login": {
        "kind": "page",
        "hasPasswordForm": False,
        "title": "SYNTHETIC page behind a credentialed link (fixture)",
        "body": "<html><body><h1>SYNTHETIC page - lab fixture</h1></body></html>",
    },
    "https://lab.invalid/synthetic-loop-a": {
        "kind": "redirect",
        "location": "https://lab.invalid/synthetic-loop-b",
        "note": "SYNTHETIC redirect loop, half A.",
    },
    "https://lab.invalid/synthetic-loop-b": {
        "kind": "redirect",
        "location": "https://lab.invalid/synthetic-loop-a",
        "note": "SYNTHETIC redirect loop, half B.",
    },
    "https://lab.invalid/synthetic-hop-1": {"kind": "redirect", "location": "https://lab.invalid/synthetic-hop-2"},
    "https://lab.invalid/synthetic-hop-2": {"kind": "redirect", "location": "https://lab.invalid/synthetic-hop-3"},
    "https://lab.invalid/synthetic-hop-3": {"kind": "redirect", "location": "https://lab.invalid/synthetic-hop-4"},
    "https://lab.invalid/synthetic-hop-4": {"kind": "redirect", "location": "https://lab.invalid/synthetic-hop-5"},
    "https://lab.invalid/synthetic-hop-5": {"kind": "redirect", "location": "https://lab.invalid/synthetic-hop-6"},
    "https://lab.invalid/synthetic-hop-6": {"kind": "redirect", "location": "https://lab.invalid/synthetic-hop-7"},
    "https://lab.invalid/synthetic-hop-7": {"kind": "redirect", "location": "https://example.invalid/synthetic-clean-page"},
}


def main():
    FILES_DIR.mkdir(parents=True, exist_ok=True)
    manifest_files = []
    for name, data in sorted(FILES.items()):
        path = FILES_DIR / name
        path.write_bytes(data)
        manifest_files.append(
            {"name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        )
    pages_path = FIX_DIR / "pages.json"
    pages_path.write_text(json.dumps(PAGES, indent=2, sort_keys=True) + "\n")
    manifest = {
        "note": "SYNTHETIC fixtures only. Lab-only, defensive, no real malware, no real destinations.",
        "files": manifest_files,
        "pages": sorted(PAGES.keys()),
    }
    (FIX_DIR / "MANIFEST.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(f"Wrote {len(manifest_files)} fixture files, {len(PAGES)} fixture pages.")


if __name__ == "__main__":
    main()
