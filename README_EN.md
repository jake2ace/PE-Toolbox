# PE-Toolbox

**English** | [简体中文](README.md)

A from-scratch Python toolkit and bilingual study log for Windows PE (Portable Executable) internals and binary analysis. Each stage is implemented by hand to reinforce both Python binary manipulation and Windows PE/memory-mapping mechanics.

![PE Disk Layout vs. Virtual Memory Layout](docs/assets/pe-disk-vs-memory-en.png)

---

## Roadmap & Progress

| Stage | Module | Scope | Status | Notes |
|---|---|---|---|---|
| 0 | `tools/pe_common.py` | Little-endian binary readers (`struct`), `align_up`, manual RVA <-> File Offset conversion & edge cases | ✅ Done | [EN](docs/stage0-pe-rva-file-offset-en.md) / [中文](docs/stage0-pe-rva-file-offset-zh.md) |
| 1 | `tools/triage.py` | Quick PE triage: basic info, section perms & entropy, TLS callbacks, strict Authenticode vs. overlay, section slack, all-section embedded PE carving, 3-level resources, suspicious import combos | ✅ Done | [EN](docs/stage1-pe-triage-en.md) / [中文](docs/stage1-pe-triage-zh.md) |
| 2 | `tools/sigscan.py` | Wildcard byte-pattern scanning (loop + overlapping regex lookahead) & relative target resolution (`capstone`) | 🚧 Planned | — |
| 3 | `tools/apihash.py` | Export-table API hash lookup (FNV-1a & extensible hash registry) | 🚧 Planned | — |
| 4 | `tools/fixdump.py` | Memory dump section-header, ImageBase, and IAT recovery | 🚧 Planned | — |
| 5 | `tools/memdiff.py` | Disk-to-memory PE comparison with manual relocation & hook classification | 🚧 Planned | — |
| 6 | `tools/fixheader.py` | Pure-`struct` malformed PE header repair | 🚧 Optional | — |

---

## Quick Start

```bash
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# Run built-in unit tests; optionally pass any local PE binary to cross-check RVA <-> File Offset against pefile
python tools/pe_common.py
python tools/pe_common.py /path/to/sample.exe

# Run static PE triage (-i expands all imported APIs; --out dumps suspicious slack, resources, and carved PEs)
python tools/triage.py /path/to/sample.exe
python tools/triage.py /path/to/sample.exe -i --out dumps/
```

## Disclaimer

- Educational repository focused on Windows PE mechanics and static/binary analysis tooling; no copyrighted or protected binaries are included.
- Tool code is written and verified by hand; documentation text is polished with AI assistance.
