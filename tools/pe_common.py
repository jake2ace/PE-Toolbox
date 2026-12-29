import struct as st
import sys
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


# x: raw value (section size / offset); a: alignment granularity (e.g. 0x200 FileAlignment / 0x1000 SectionAlignment)
def align_up(x, a):
    if x < 0 or a <= 0:
        raise ValueError("x < 0 or a <= 0")
    return ((x + (a - 1)) // a) * a


# RVA -> PE file offset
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


# PE file offset -> RVA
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


if __name__ == "__main__":
    assert read_u16(b"\x4D\x5A", 0) == 0x5A4D
    assert read_u32(b"\x78\x56\x34\x12", 0) == 0x12345678
    assert read_u64(b"\x08\x07\x06\x05\x04\x03\x02\x01", 0) == 0x0102030405060708
    assert align_up(0, 0x1000) == 0
    assert align_up(1, 0x1000) == 0x1000
    assert align_up(0x1000, 0x1000) == 0x1000
    assert align_up(0x1001, 0x1000) == 0x2000
    assert align_up(7, 5) == 10
    print("read_* & align_up ok")

    if len(sys.argv) > 1:
        pe = pf.PE(sys.argv[1])
        ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        ep_off = rva_to_file_off(pe, ep)
        assert ep_off == pe.get_offset_from_rva(ep)
        assert ep == file_off_to_rva(pe, ep_off)
        for sec in pe.sections:
            if sec.PointerToRawData == 0 or sec.SizeOfRawData == 0:
                continue
            assert rva_to_file_off(pe, sec.VirtualAddress) == pe.get_offset_from_rva(sec.VirtualAddress)
            assert file_off_to_rva(pe, sec.PointerToRawData) == pe.get_rva_from_offset(sec.PointerToRawData)
        print(f"PE conversion cross-check ok: {sys.argv[1]}")
