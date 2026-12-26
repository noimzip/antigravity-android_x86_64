#!/usr/bin/env python3
"""Unit tests for x86_64 ELF/pclntab detection and syscall patches."""
import os
import struct
import sys

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PATCHES_DIR = os.path.dirname(TESTS_DIR)
sys.path.insert(0, os.path.join(PATCHES_DIR, "engine"))
sys.path.insert(0, os.path.join(PATCHES_DIR, "groups", "syscalls"))

import elf_scanner
import pclntab_scanner
import faccessat
import fchmodat
import pidfd


def build_synthetic_x86_64_elf():
    # Layout:
    # 0x0000: ELF64 header (64 bytes)
    # 0x0040: Program header PT_LOAD (56 bytes)
    # 0x0100: .text (code for 3 Go funcs)
    # 0x0300: .gopclntab (Go 1.20+ header with min_lc=1, funcname tab, functab)
    # 0x0600: .shstrtab
    # 0x0680: Section headers (null, .text, .shstrtab)
    buf = bytearray(0x800)

    # Code bodies for the 3 functions inside .text (at 0x100)
    # func 0: syscall.faccessat2 -> mov $439, %eax; call rel32; ret
    fn0 = b"\x55\x48\x89\xe5" + b"\xb8\xb7\x01\x00\x00" + b"\xe8\x00\x00\x00\x00\xc9\xc3"
    # func 1: syscall.fchmodat2 -> mov $452, %eax; call rel32; ret
    fn1 = b"\x55\x48\x89\xe5" + b"\xb8\xc4\x01\x00\x00" + b"\xe8\x00\x00\x00\x00\xc9\xc3"
    # func 2: internal/syscall/unix.PidFDOpen -> mov $434, %eax; 5-byte nop; call rel32; test %rcx,%rcx; je +2; ret
    fn2 = (
        b"\x55\x48\x89\xe5"
        + b"\xb8\xb2\x01\x00\x00"
        + b"\x0f\x1f\x44\x00\x00"
        + b"\xe8\x11\x22\x33\x44"
        + b"\x48\x85\xc9\x74\x02\xc9\xc3"
    )
    fn3_end = b"\xc3"

    text_off = 0x100
    o0 = 0
    o1 = len(fn0)
    o2 = o1 + len(fn1)
    o3 = o2 + len(fn2)
    text_bytes = fn0 + fn1 + fn2 + fn3_end
    buf[text_off:text_off + len(text_bytes)] = text_bytes

    # Build .gopclntab at 0x300
    pcln_off = 0x300
    names = [
        b"syscall.faccessat2\x00",
        b"syscall.fchmodat2\x00",
        b"internal/syscall/unix.PidFDOpen\x00",
        b"runtime.end\x00",
    ]
    funcname_rel = 0x48
    name_offs = []
    cur = pcln_off + funcname_rel
    for nm in names:
        name_offs.append(cur - (pcln_off + funcname_rel))
        buf[cur:cur + len(nm)] = nm
        cur += len(nm)

    # functab starts at 0x100 relative to pcln_off
    ftab_rel = 0x100
    ftab_abs = pcln_off + ftab_rel
    nfunc = 4
    entries = [o0, o1, o2, o3]
    # _func structs placed after (nfunc + 1) * 8 bytes
    func_struct_rel = (nfunc + 1) * 8
    for i in range(nfunc):
        f_rel = func_struct_rel + i * 8
        struct.pack_into("<II", buf, ftab_abs + i * 8, entries[i], f_rel)
        struct.pack_into("<Ii", buf, ftab_abs + f_rel, entries[i], name_offs[i])
    struct.pack_into("<II", buf, ftab_abs + nfunc * 8, len(text_bytes), 0)

    # pclntab header (72 bytes): magic, pad1, pad2, min_lc=1, ptr_size=8, nfunc, nfiles, textStart, funcnameOff, ...
    struct.pack_into(
        "<IBBBBQQQQQQQQ",
        buf,
        pcln_off,
        0xFFFFFFF1, 0, 0, 1, 8,
        nfunc, 0, 0, funcname_rel, 0, 0, 0, ftab_rel,
    )

    # .shstrtab at 0x600
    shstr_off = 0x600
    shstr = b"\x00.text\x00.shstrtab\x00"
    buf[shstr_off:shstr_off + len(shstr)] = shstr

    # Section headers at 0x680 (3 entries * 64 bytes)
    shoff = 0x680
    # 1: .text (sh_name=1)
    struct.pack_into("<IIQQQQIIQQ", buf, shoff + 64, 1, 1, 6, text_off, text_off, len(text_bytes), 0, 0, 16, 0)
    # 2: .shstrtab (sh_name=7)
    struct.pack_into("<IIQQQQIIQQ", buf, shoff + 128, 7, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)

    # Program header at 0x40
    struct.pack_into("<IIQQQQQQ", buf, 0x40, 1, 5, 0, 0, 0, len(buf), len(buf), 0x1000)

    # ELF64 header at 0x00 (EM_X86_64 = 62, ET_DYN = 3)
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # ELFCLASS64
    buf[5] = 1  # ELFDATA2LSB
    buf[6] = 1  # EV_CURRENT
    struct.pack_into("<HHIQQQIHHHHHH", buf, 16, 3, 62, 1, 0, 0x40, shoff, 0, 64, 56, 1, 64, 3, 2)
    return buf


def main():
    data = build_synthetic_x86_64_elf()
    assert elf_scanner.detect_arch(data, 0) == "x86_64"
    assert elf_scanner.find_elf_headers(data) == [0]

    for mod in (faccessat, fchmodat, pidfd):
        ok, info = mod.apply(data, dry_run=True, allow_missing=False)
        assert ok and info["status"] == "dry_run", (mod.__name__, ok, info)

        ok, info = mod.apply(data, dry_run=False, allow_missing=False)
        assert ok and info["status"] == "patched", (mod.__name__, ok, info)

        ok, info = mod.apply(data, verify=True, allow_missing=False)
        assert ok and info["status"] == "verified", (mod.__name__, ok, info)

        ok, info = mod.apply(data, dry_run=False, allow_missing=False)
        assert ok and info["status"] == "already_patched", (mod.__name__, ok, info)

    # Verify exact patched syscall numbers in .text
    assert b"\xb8\x0d\x01\x00\x00" in data  # SYS_faccessat = 269
    assert b"\xb8\x0c\x01\x00\x00" in data  # SYS_fchmodat = 268
    assert b"\xb9\x26\x00\x00\x00\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x48\x85\xc9" in data
    print("[PASS] test_x86_64_patches: all x86_64 ELF/pclntab/syscall patch assertions passed")


if __name__ == "__main__":
    main()
