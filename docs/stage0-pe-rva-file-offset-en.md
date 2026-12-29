# Moving From C/C++ to Python for PE Tools (0): `pe_common` and RVA / File Offset Notes

> Note: Personal study log. All code was written and tested by hand; the wording was polished with AI.  
> [中文版](./stage0-pe-rva-file-offset-zh.md)

I usually write PE loaders and low-level tools in C/C++, and I'm starting a small Python PE toolkit to practice Python along the way. Stage 0 is the shared helper module `pe_common.py`: integer reads, alignment, and manual RVA <-> File Offset conversion. Below are the actual pitfalls I ran into.

---

## 1. Python Gotchas Coming From C/C++

- **`struct.unpack_from` returns a `tuple`**: Coming from `*(uint32_t*)(buf + off)`, I forgot `[0]` and hit `TypeError` when passing the result to `hex()`. Even for one field, it returns `(value,)`. Also guard `off < 0` because Python negative indices wrap to the end of the buffer.
- **`/` always returns a `float`**: Unlike C, `8 / 4` is `2.0`. Use `//` for integer math.
- **`align_up(x, a)`**: `((x + (a - 1)) // a) * a`. Easy mistakes: rejecting `x == 0` (only `x < 0` or `a <= 0` is invalid) and forgetting `* a` at the end.
- **`if __name__ == "__main__":`**: Runs self-tests when executed directly, skipped when imported by other tools.

---

## 2. PE Disk Layout vs. Virtual Memory

![PE Disk Layout vs. Virtual Memory Layout](./assets/pe-disk-vs-memory-en.png)

Three addresses to keep separate:
- **File Offset**: Offset from byte 0 on disk, packed by `FileAlignment` (usually `0x200`).
- **RVA**: Offset from `ImageBase` in memory, expanded by `SectionAlignment` (`0x1000`) so `.text` (R+X), `.rdata` (R), and `.data` (R+W) sit on separate pages.
- **VA**: Absolute address in memory (`ImageBase + RVA`). Note that `VirtualAddress` in the section header is actually an **RVA**, not a VA.

Section header fields follow a simple rule: `Raw` = disk (`PointerToRawData`, `SizeOfRawData`), `Virtual` = memory (`VirtualAddress`, `Misc_VirtualSize`).

---

## 3. Conversion Logic & 5 Edge Cases I Hit

Manual PE mapping does `memset(0)` on the image, then `memcpy` of `SizeOfRawData` bytes per section. Since the in-section offset `delta` never changes:
- RVA -> File Offset: `rva - VirtualAddress + PointerToRawData`
- File Offset -> RVA: `off - PointerToRawData + VirtualAddress`

The bugs I ran into were all edge cases:

1. **Uninitialized tail (`Misc_VirtualSize > SizeOfRawData`)**: Uninitialized globals exist only in zero-filled memory, not on disk. If `delta` passes `SizeOfRawData`, applying the formula points past the section's disk end -> return `None`.
2. **Off-by-one (`>=`, not `>`)**: Valid in-section offsets are `0 .. SizeOfRawData - 1`, so reject with `delta >= sec.SizeOfRawData`. Because `delta >= 0`, this also handles `SizeOfRawData == 0` automatically.
3. **`or` (not `and`) + `PointerToRawData == 0`**: Sections with no raw data (`.bss` or malformed sections) set `PointerToRawData == 0`; without checking it, `delta + 0` falsely points into the DOS/PE headers.
4. **Strict `< SizeOfHeaders`**: In real PEs, `SizeOfHeaders` and `.text`'s `PointerToRawData` are often both `0x400`. Writing `off <= SizeOfHeaders` catches `.text`'s start as a header offset.
5. **Zero `Misc_VirtualSize` and Overlay**: Fall back to `SizeOfRawData` if `Misc_VirtualSize == 0`. Appended overlay bytes past the last section are never mapped into memory, so `file_off_to_rva` falls through the loop and returns `None`.

---

## 4. Code & Verification

```python
import struct as st
import pefile as pf


def read_u16(data, off):
    if off < 0:
        raise ValueError("off < 0")
    return st.unpack_from("<H", data, off)[0]


def read_u32(data, off):
    if off < 0:
        raise ValueError("off < 0")
    return st.unpack_from("<I", data, off)[0]


def read_u64(data, off):
    if off < 0:
        raise ValueError("off < 0")
    return st.unpack_from("<Q", data, off)[0]


def align_up(x, a):
    if x < 0 or a <= 0:
        raise ValueError("x < 0 or a <= 0")
    return ((x + (a - 1)) // a) * a


def rva_to_file_off(pe: pf.PE, rva: int):
    if rva < 0:
        return None
    if rva < pe.OPTIONAL_HEADER.SizeOfHeaders:
        return rva
    for sec in pe.sections:
        if sec.Misc_VirtualSize != 0:
            vsize = sec.Misc_VirtualSize
        else:
            vsize = sec.SizeOfRawData
        if sec.VirtualAddress <= rva and rva < sec.VirtualAddress + vsize:
            delta = rva - sec.VirtualAddress
            if delta >= sec.SizeOfRawData or sec.PointerToRawData == 0:
                return None
            else:
                return delta + sec.PointerToRawData
    return None


def file_off_to_rva(pe: pf.PE, off: int):
    if off < 0:
        return None
    if off < pe.OPTIONAL_HEADER.SizeOfHeaders:
        return off
    for sec in pe.sections:
        if sec.PointerToRawData == 0 or sec.SizeOfRawData == 0:
            continue
        if off >= sec.PointerToRawData and off < sec.PointerToRawData + sec.SizeOfRawData:
            return off - sec.PointerToRawData + sec.VirtualAddress
    return None
```

Verified on a real x64 PE by asserting `AddressOfEntryPoint` and every section's start against `pe.get_offset_from_rva()` and `pe.get_rva_from_offset()` (plus round-trip conversion).

Next up: Stage 1 (`triage.py`) for quick PE inspection.
