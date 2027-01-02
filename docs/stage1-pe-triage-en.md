# Moving From C/C++ to Python for PE Tools (1): `triage.py` Pitfalls and Static Detection Notes

> Note: Personal study log; wording polished with AI.  
> [中文版](./stage1-pe-triage-zh.md)

Following Stage 0 (`pe_common.py`), Stage 1 is a quick PE triage script (`triage.py`). Feed it an `.exe` or `.sys` driver and it prints a one-page summary covering basic info, section headers, TLS callbacks, overlay, section slack, embedded PEs across all sections, resources, and suspicious import combos. Anything unusual gets flagged with `[!]`, `--out` dumps suspicious regions to separate files, and `-i` expands the full import list.

This stage is much longer than Stage 0, and I hit plenty of Python and PE gotchas along the way. Here's a log of what broke, what PE details I finally pinned down, and a few thoughts on static detection.

---

## 1. Python Gotchas Coming From C/C++

- **`import` executes top-level code immediately**: In C, `#include` only brings in declarations. Python has no such separation—putting `argparse` calls at the top level caused `import triage` to immediately run `parse_args()` and crash before ever reaching `if __name__ == "__main__":`. Moving argument parsing inside `def main():` fixed it, and later let me run quick in-memory unit tests by importing `triage` directly.
- **Strings are immutable**: Out of habit from `char perm[4] = "---"` in C, I tried mutating a single character in place and hit an error. Python `str` acts like `const char*`—build it up with `+=` from `""`, or edit a mutable `list` and call `"".join()`.
- **Small bugs I actually hit**:
  - `flags.count()` raises `TypeError` (`.count(x)` counts occurrences of `x`); list length is `len(flags)` or just `if flags:`.
  - Float formatting is `{entropy:.2f}` (like C's `%.2f`), not `{entropy:float}`; forgetting the `f` prefix printed `{ep_sec}` literally.
  - Leaving `pass` in the `else:` branch without resetting `str_flag = ""` caused `UnboundLocalError` on normal sections and leaked alerts from previous iterations.
  - Putting `if ep_sec is None:` *inside* the `for` loop match branch made it dead code—if the entry point is outside all sections, the match branch never runs.
  - Removing `else:` in the TLS loop without adding `continue` caused malformed pointers below `ImageBase` to fall through and print a second line with a negative RVA.
- **Handy Python idioms worth remembering**:
  - `MAP.get(key, fallback)` for clean dict lookups without 4-line `if / else` blocks.
  - Conditional expression (ternary): `val_true if cond else val_false` (same as C's `cond ? a : b`, just with the condition in the middle).
  - `enumerate(seq)` to get `(idx, item)` together—handy so dumped files like `slack_{idx}_{name}.bin` never overwrite each other when two sections share a name.
  - `.strip(b"\x00\xcc\x90")` / `.rstrip(b"\x00")` treat the argument as a **set of allowed bytes**, not an exact substring.
  - Byte repetition + slicing: `(b"PADDINGXXPADDING" * (n // 16 + 1))[:n]` builds an exact `n`-byte reference pattern.
  - `combo.issubset(imported)` checks whether every API in a suspicious combo is present in the imported `set`.

---

## 2. PE Details That Trip People Up (and Structures I Filled In)

![4 Core PE Structures for Static Triage](./assets/pe-triage-structures-en.png)

1. **Mixed up RVA and VA again**: While checking which section owns the entry point, I accidentally compared `ep_va` (VA) against `sec.VirtualAddress` (RVA), so nothing ever matched. Also, resource-only DLLs legitimately have `AddressOfEntryPoint == 0`, so check `ep_rva == 0` first to avoid false alarms.
2. **Section names and permissions**:
   - `sec.Name` is an 8-byte null-padded `bytes` object—clean it with `.rstrip(b"\x00").decode("ascii", errors="replace")` (keeping `errors="replace"` so garbage non-ASCII names don't crash the script).
   - Don't only check `permission == "RWX"`—a section marked `-WX` (writable + executable without Read) would slip right past. Check `"W" in permission and "X" in permission`.
3. **TLS Callbacks**:
   - Think of TLS callbacks as hidden `DllMain`-like hooks invoked by `ntdll` **before `EntryPoint` (`main`)**—a classic place for anti-debug or unpacking code.
   - `IMAGE_TLS_DIRECTORY.AddressOfCallBacks` is a **VA**, not an RVA: subtract `ImageBase`, convert via Stage 0's `rva_to_file_off()`, and read 8-byte (x64) or 4-byte (x86) pointers until `0`.
   - Guard with `hasattr(pe, "DIRECTORY_ENTRY_TLS")`, cap the loop (e.g. 64 entries) to avoid infinite loops on broken tables, and check `cur_off + ptr_size > len(data)` before unpacking.
4. **Overlay and `DATA_DIRECTORY[4]` (Security Directory)**:
   - Anything after the last raw section end is overlay data; the Windows loader doesn't map it, but the binary can read it from disk at runtime.
   - Authenticode digital signatures live at the end of the file too, referenced by `DATA_DIRECTORY[4]`. Classic PE quirk: out of all 16 data directories, **only Security Directory #4 stores a File Offset in `VirtualAddress`** instead of an RVA.
   - Only ignore the overlay when `end_of_pe == sec_dir.VirtualAddress and overlay_size == sec_dir.Size` matches **exact byte for byte**—otherwise someone can append a hidden payload right after a legitimate signature.
5. **Section Slack (shipping box vs. cargo)**:
   - Treat `RawSize` as the shipping box (aligned to `0x200` on disk) and `VSize` as the actual cargo:
     - **`RawSize > VSize`** (e.g. `.text`): leftover space exists inside the box starting at `PointerToRawData + Misc_VirtualSize`. Normal padding is `0x00`/`0xCC`/`0x90` in code sections and `0x00` in data sections. Because sections map on `0x1000` pages, `.text` slack gets mapped with execute permission—a neat spot for small injected code.
     - **`VSize > RawSize`** (e.g. `.data` with `.bss`): the box on disk is already packed full; the extra zero bytes are only allocated in RAM after loading, so there is no disk slack.
6. **3-Level Resource Tree (`DATA_DIRECTORY[2]`)**:
   - Something I had skipped when learning manual PE mapping: `Level 1 (Type: RT_ICON / RT_RCDATA / Name) -> Level 2 (ID or Name) -> Level 3 (Language: 1033 / 2052 / 0) -> Leaf (IMAGE_RESOURCE_DATA_ENTRY)`.
   - Bit 31 distinguishes named entries from integer IDs and subdirectories from data leaves. Internal directory offsets are relative to the start of `.rsrc`, **except the leaf `OffsetToData`, which is an RVA**.

---

## 3. Notes on Static Detection Trade-offs

![triage.py Static Triage Flow & Blind-Spot Coverage](./assets/pe-triage-pipeline-en.png)

### 3.1 Two Real Compiler False Positives (and False Positives vs. Missed Detections)

Running `triage.py` on a completely normal MSVC x64 executable (`t64.exe`) immediately fired two `[!]` alerts, which turned out to be the best part of this stage:

1. **MSVC merging `.bss` into `.data`**:
   - `t64.exe`'s `.data` showed `VSize=0x4144 / RawSize=0x1400`, `RW-`, entropy `1.98`—completely normal because MSVC folds uninitialized globals into `.data`.
   - Adding an execute-bit check (`X`) silences this false positive, **but** creates a real trade-off: a packer can keep its unpacking section `RW-` on disk and call `VirtualProtect` at runtime to flip it executable.
   - Picking an arbitrary size cutoff like `64KB` doesn't fix it either—real shellcode/loaders can easily be 4–16KB, while a normal C program with a 1MB static buffer blows past 64KB anyway.
   - Root cause: on disk, an uninitialized `.bss` buffer and empty `RW-` space reserved for runtime unpacking look identical. So section checks are only clues—keep `HugeVSize` focused on executable sections to avoid noise, and rely on imports (`VirtualAlloc` / `VirtualProtect`) plus dynamic memory diffing (`memdiff`) to catch runtime permission flips.

2. **MSVC `PADDINGXXPADDING` in `.rsrc` slack**:
   - The first slack run flagged 12 bytes at the end of `.rsrc`: `50414444494e475858504144` (`"PADDINGXXPAD"`), which is MSVC's repeating `"PADDINGXXPADDING"` linker padding.
   - Don't lazily ignore it with `b"PADDING" in slack`—strip trailing `0x00` and compare the entire slice byte-for-byte against the repeating pattern so nobody can hide bytes right after `"PADDING"`.

### 3.2 Real-World Scenario: Open-Source HV Shell + Real PE Hidden Inside `.data`

Thinking back to a game-cheat writeup where an open-source hypervisor wrapper hid its real PE payload inside `.data` and loaded it after init:

- If the hidden PE in `.data` is encrypted or compressed, `.data` entropy jumps past `7.2` and the section table flags it immediately.
- **Blind spot**: if the hidden PE is plaintext or single-byte XOR encoded (single-byte XOR doesn't change byte distribution, so entropy stays around `5.5–6.5`), section entropy alone misses it.
- **Closing that gap**: I added `check_embedded_pe` to scan **every section** (not just `.data`) for embedded PEs. Because raw `b"MZ"` triggers tons of false hits, it runs a 4-step check: `MZ` -> enough room for 64-byte DOS header -> `e_lfanew` in `0x40..0x1000` -> `PE\x00\x00` -> valid `Machine` (`x86` / `x64` / `ARM64`). When matched, `pefile(..., fast_load=True)` estimates the inner PE's disk size and `--out` carves it straight into a standalone file you can feed right back into `triage.py`.
- **Don't hard-flag HV traits**: legitimate software (VMware, VirtualBox, Hyper-V, sandboxes) legitimately uses hypervisor APIs and virtualization instructions. Static triage should only fire `[!]` on clearly abnormal structures; deeper confirmation belongs to byte-pattern scanning (`sigscan`), memory diffing (`memdiff`), and timing checks.

---

## 4. Verification

On the clean MSVC x64 binary (`t64.exe`), all 8 checks report **0 false positives**. On a modified test copy with a relocated entry point, `RWX` `.data` containing an embedded 1KB x64 driver PE, randomized `.pdata`, 2 x64 TLS callbacks, non-padding `.text` slack, a fake signature with 64 extra trailing bytes, high-entropy/MZ resources, and `VirtualAlloc + VirtualProtect + CreateThread` imports, every single check triggers cleanly:

```text
samples/suspicious_x64_test.exe
Arch:64 bit
Subsystem: Windows CUI
[!] Unusual EntryPoint section: .data
RVA:0x00014000 VA:0x140014000 SecName:.data

[Sections]
Name       RVA        VSize      RawSize    Perm   Entropy  Flags
------------------------------------------------------------------------
.text      0x00001000 0x0000EE21 0x0000F000 R-X    6.39
.rdata     0x00010000 0x00003884 0x00003A00 R--    4.83
.data      0x00014000 0x00004144 0x00001400 RWX    1.98     [!]RWX|HugeVSize(0x4144/0x1400)
.pdata     0x00019000 0x00000B40 0x00000C00 R--    7.94     [!]High Entropy7.94
...

[TLS]
[!] TLS Callback #0: VA=0x140001234 | RVA=0x00001234
[!] TLS Callback #1: VA=0x140005678 | RVA=0x00005678

[Overlay]
[!] 含数字签名 (FileOffset=0x0001A600, Size=0x100)，但与 Overlay 区间不匹配，疑似签名后夹藏数据
[!] 发现 Overlay: FileOffset=0x0001A600, Size=320 bytes (0x140), Head=00010000abababababababababababab

[Section Slack]
[!] 节缝隙异常: .text | FileOffset=0x0000F221 | Size=479 bytes (0x1DF) | Head=46414b455f534c41434b5f444154415f

[Embedded PE in Sections]
[!] 节内嵌 PE: .data | FileOffset=0x00013000 | RVA=0x00014200 | Arch=x64 | Size=1024 bytes (0x400)
    -> 已抠出内嵌 PE: .../embedded_pe_0_data_0x13000.bin

[Resources]
RT_ICON            3            0      0x0001A660 2216       5.26     [!] EmbeddedPE(MZ)
RT_ICON            5            0      0x0001B470 9640       7.98     [!] LargeHighEntropy(7.98)

[Imports]
DLLs (2), Total APIs (86): KERNEL32.dll(83), SHLWAPI.dll(3)
[!] 命中可疑导入组合 [Shellcode自加载/改权限执行]: CreateThread, VirtualAlloc, VirtualProtect
[!] 命中可疑导入组合 [动态加载+运行时改执行权限]: GetProcAddress, LoadLibrary, VirtualProtect
```

Feeding the carved `embedded_pe_0_data_0x13000.bin` straight back into `triage.py` cleanly identifies it as `64 bit`, `Native (Driver)`, `.text R-X`.

Next up: Stage 2 — byte-pattern scanner `sigscan.py`.
