# Phase 0 — Frozen scanner manifest

**Frozen:** Dec 2, 2026 (extraction date, America/Chicago)
**Source zip:** `~/workspace/user/files/Domonique-Recovery-Source-20261109-092131.zip`
**Source location inside zip:** `Domonique-Recovery-Source-20261109-092131\domonique-local\server\`
**Extraction method:** Python `zipfile` (filenames in the zip use backslashes); bytes copied verbatim, no edits.

## Frozen files

| File | Size (bytes) | SHA-256 |
|---|---|---|
| `security-core.js` | 7053 | `da7df05ea8323e5a5b8aff3653134f49d5fd7306ab244f2eedb9de3d91373518` |
| `test-security.js` | 1015 | `2f4f6c5c0e566267f97c4135e06a48c7f5629155f2dd86164503ab51fbb35a38` |

## Statement

The scanner logic was **not modified**. `security-core.js` and `test-security.js` in this folder are verbatim copies of the files above. No scoring rule, threshold, finding code, or verdict boundary was changed, added, or removed.

The frozen scanner's scoring, as read (not changed):

- Verdicts: `quarantine` ≥ 80, `high` ≥ 50, `medium` ≥ 20, `low` < 20.
- `analyzeFile(file)` — static analysis only. Detects Windows-executable (`MZ`), PDF (`%PDF-`), ZIP container (`PK`) by magic bytes; inspects PDF markers (`/JavaScript` 40, `/Launch` 60, `/OpenAction` 25, `/EmbeddedFile` 35, `/RichMedia` 20); inspects ZIP/Office entries (VBA project 55, ActiveX 45, embedded object 35, external-content rels 25, dynamic field e.g. DDEAUTO 35, parse error 25, expansion risk 65); flags disguised executables (30) and PDFs with a non-PDF extension (20); executable content scores 70.
- `analyzeUrl(raw)` — heuristic only; the destination is **never fetched**. Unsafe scheme 80, embedded credentials 35, Punycode hostname 20, raw-IP host 20, unparseable URL 60.
- The scanner's own note, unchanged: *"Static analysis reduces risk but cannot prove a file is safe."*

Any bug or expectation mismatch found during Phase 0 is reported in `PHASE-0-RESULT.md` and the frozen files are left unchanged. Fixes, if Jason approves them, belong in a later phase with a new frozen version — never as a silent edit here.

## Verification

Recompute at any time with:

```sh
sha256sum frozen/security-core.js frozen/test-security.js
```

The hashes must match the table above. If they do not, the freeze is broken and Phase 0 results are void.
