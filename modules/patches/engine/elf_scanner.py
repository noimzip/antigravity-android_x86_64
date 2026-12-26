"""
elf_scanner.py - Locates ELF headers and .text sections in 64-bit Little-Endian binaries.
"""
import struct
from typing import List, Tuple, Optional, Union

ELF_MAGIC = b"\x7fELF"
EM_X86_64 = 62
EM_AARCH64 = 183
SUPPORTED_MACHINES = (EM_AARCH64, EM_X86_64)


def detect_arch(data: Union[bytes, bytearray, memoryview], base: int = 0) -> Optional[str]:
    if base + 20 > len(data) or data[base:base + 4] != ELF_MAGIC or data[base + 4] != 2 or data[base + 5] != 1:
        return None
    e_machine = struct.unpack_from("<H", data, base + 18)[0]
    if e_machine == EM_AARCH64:
        return "arm64"
    if e_machine == EM_X86_64:
        return "x86_64"
    return None


def is_valid_elf64(data: Union[bytes, bytearray, memoryview], base: int) -> bool:
    if base + 64 > len(data):
        return False
    if data[base:base + 4] != ELF_MAGIC or data[base + 4] != 2 or data[base + 5] != 1:
        return False
    e_type = struct.unpack_from("<H", data, base + 16)[0]
    e_machine = struct.unpack_from("<H", data, base + 18)[0]
    if e_machine not in SUPPORTED_MACHINES or e_type not in (2, 3):
        return False

    e_phoff = struct.unpack_from("<Q", data, base + 32)[0]
    e_phentsize = struct.unpack_from("<H", data, base + 54)[0]
    e_phnum = struct.unpack_from("<H", data, base + 56)[0]
    if e_phoff > 0 and e_phnum > 0:
        if e_phentsize != 56 or (base + e_phoff + e_phnum * e_phentsize) > len(data):
            return False

    e_shoff = struct.unpack_from("<Q", data, base + 40)[0]
    e_shentsize = struct.unpack_from("<H", data, base + 58)[0]
    e_shnum = struct.unpack_from("<H", data, base + 60)[0]
    e_shstrndx = struct.unpack_from("<H", data, base + 62)[0]
    if e_shnum > 0 and e_shoff > 0:
        if e_shentsize != 64 or e_shnum > 4096 or e_shstrndx >= e_shnum:
            return False
        if (base + e_shoff + e_shnum * e_shentsize) > len(data):
            return False
    return True

def find_elf_headers(data: Union[bytes, bytearray, memoryview]) -> List[int]:
    bases = []
    if is_valid_elf64(data, 0):
        bases.append(0)
    pos = 4
    while True:
        pos = data.find(ELF_MAGIC, pos)
        if pos == -1:
            break
        if is_valid_elf64(data, pos):
            bases.append(pos)
        pos += 4
    return bases

def get_text_section(data: Union[bytes, bytearray, memoryview], base: int) -> Optional[Tuple[int, int]]:
    if base + 64 > len(data):
        return None
    e_shoff = struct.unpack_from("<Q", data, base + 40)[0]
    e_shentsize = struct.unpack_from("<H", data, base + 58)[0]
    e_shnum = struct.unpack_from("<H", data, base + 60)[0]
    e_shstrndx = struct.unpack_from("<H", data, base + 62)[0]

    if e_shoff > 0 and e_shnum > 0 and e_shentsize == 64 and e_shstrndx < e_shnum:
        table_end = base + e_shoff + e_shnum * e_shentsize
        if table_end <= len(data):
            shstr_entry = base + e_shoff + e_shstrndx * e_shentsize
            if shstr_entry + 32 <= len(data):
                shstr_off, shstr_size = struct.unpack_from("<QQ", data, shstr_entry + 24)
                shstr_start = base + shstr_off
                shstr_end = shstr_start + shstr_size
                if 0 <= shstr_start < len(data) and shstr_end <= len(data):
                    shstr = data[shstr_start:shstr_end]
                    for i in range(e_shnum):
                        s_entry = base + e_shoff + i * e_shentsize
                        if s_entry + 32 <= len(data):
                            sh_name = struct.unpack_from("<I", data, s_entry)[0]
                            sh_offset, sh_size = struct.unpack_from("<QQ", data, s_entry + 24)
                            if 0 <= sh_name < len(shstr):
                                end = shstr.find(b"\x00", sh_name)
                                sec_name = shstr[sh_name:end] if end != -1 else shstr[sh_name:]
                                if sec_name == b".text":
                                    text_start = base + sh_offset
                                    if 0 <= text_start < len(data) and text_start + sh_size <= len(data):
                                        return text_start, sh_size

    # Fallback for stripped binaries via Program Headers (PT_LOAD executable)
    e_phoff = struct.unpack_from("<Q", data, base + 32)[0]
    e_phentsize = struct.unpack_from("<H", data, base + 54)[0]
    e_phnum = struct.unpack_from("<H", data, base + 56)[0]
    if e_phoff > 0 and e_phnum > 0 and e_phentsize >= 56:
        for idx in range(e_phnum):
            ph_entry = base + e_phoff + idx * e_phentsize
            if ph_entry + 56 <= len(data):
                p_type, p_flags = struct.unpack_from("<II", data, ph_entry)
                p_offset = struct.unpack_from("<Q", data, ph_entry + 8)[0]
                p_filesz = struct.unpack_from("<Q", data, ph_entry + 32)[0]
                # PT_LOAD = 1, PF_X = 1
                if p_type == 1 and (p_flags & 1):
                    seg_start = base + p_offset
                    if 0 <= seg_start < len(data) and p_filesz > 0:
                        seg_size = min(p_filesz, len(data) - seg_start)
                        return seg_start, seg_size

    return None


def get_go_text_start_offset(
    data: Union[bytes, bytearray, memoryview], base: int, pcln_base: int
) -> Optional[int]:
    """Resolve Go runtime.text file offset (differs from .text start on cgo/PIE x86_64 builds)."""
    text = get_text_section(data, base)
    if text is None:
        return None
    text_off, text_size = text

    if base + 64 > len(data):
        return text_off
    e_phoff = struct.unpack_from("<Q", data, base + 32)[0]
    e_shoff = struct.unpack_from("<Q", data, base + 40)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, base + 54)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, base + 58)
    if not (e_phoff and e_phnum and e_shoff and e_shnum and e_shentsize == 64 and e_shstrndx < e_shnum):
        return text_off

    segs = []
    for i in range(e_phnum):
        ph = base + e_phoff + i * e_phentsize
        if ph + 56 > len(data):
            break
        p_type, _, p_off, p_va, _, p_fsz, _, _ = struct.unpack_from("<IIQQQQQQ", data, ph)
        if p_type == 1:
            segs.append((p_va, p_off, p_fsz))

    def off_to_va(rel_off: int) -> Optional[int]:
        for p_va, p_off, p_fsz in segs:
            if p_off <= rel_off < p_off + p_fsz:
                return p_va + (rel_off - p_off)
        return None

    def va_to_off(va: int) -> Optional[int]:
        for p_va, p_off, p_fsz in segs:
            if p_va <= va < p_va + p_fsz:
                return p_off + (va - p_va)
        return None

    text_va = off_to_va(text_off - base)
    pcln_va = off_to_va(pcln_base - base)
    if text_va is None or pcln_va is None:
        return text_off

    shstr_entry = base + e_shoff + e_shstrndx * 64
    shstr_off, shstr_size = struct.unpack_from("<QQ", data, shstr_entry + 24)
    shstr = data[base + shstr_off:base + shstr_off + shstr_size]
    rela_off = rela_size = 0
    for i in range(e_shnum):
        s = base + e_shoff + i * 64
        sh_name = struct.unpack_from("<I", data, s)[0]
        sh_o, sh_s = struct.unpack_from("<QQ", data, s + 24)
        end = shstr.find(b"\x00", sh_name)
        name = shstr[sh_name:end] if end != -1 else shstr[sh_name:]
        if name == b".rela.dyn":
            rela_off, rela_size = base + sh_o, sh_s
            break
    if not rela_off or not rela_size:
        return text_off

    relas = {}
    md_va = None
    for r in range(rela_off, rela_off + rela_size, 24):
        if r + 24 > len(data):
            break
        r_off, _, r_add = struct.unpack_from("<QQq", data, r)
        relas[r_off] = r_add
        if r_add == pcln_va:
            md_va = r_off
    if md_va is None:
        return text_off

    # First relocated pointer in firstmoduledata targeting .text is minpc/text (runtime.text).
    for delta in range(8, 0x180, 8):
        val = relas.get(md_va + delta)
        if val is not None and text_va <= val < text_va + text_size:
            rel_off = va_to_off(val)
            if rel_off is not None:
                return base + rel_off

    return text_off
