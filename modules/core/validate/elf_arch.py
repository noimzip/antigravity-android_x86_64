#!/usr/bin/env python3
"""
elf_arch.py - Validates that the ELF binary targets the expected 64-bit architecture (ARM64 or x86_64).
"""
import sys
import struct

EM_X86_64 = 62    # 0x003E
EM_AARCH64 = 183  # 0x00B7

ARCH_MAP = {
    "arm64": (EM_AARCH64, "AArch64 (ARM64)"),
    "aarch64": (EM_AARCH64, "AArch64 (ARM64)"),
    "arm64-v8a": (EM_AARCH64, "AArch64 (ARM64)"),
    "x86_64": (EM_X86_64, "x86-64 (AMD64)"),
    "x64": (EM_X86_64, "x86-64 (AMD64)"),
    "amd64": (EM_X86_64, "x86-64 (AMD64)"),
}


def validate_arch(file_path: str, arch: str = "arm64") -> bool:
    key = (arch or "arm64").strip().lower()
    if key not in ARCH_MAP:
        raise ValueError(f"Unsupported architecture: {arch}")
    expected_machine, label = ARCH_MAP[key]

    with open(file_path, "rb") as f:
        data = f.read(20)

    if len(data) < 20:
        raise ValueError("File too short for ELF64 header")

    if data[:4] != b"\x7fELF":
        raise ValueError("Not an ELF binary")

    e_machine = struct.unpack("<H", data[18:20])[0]
    if e_machine != expected_machine:
        raise ValueError(f"Architecture mismatch: expected {label} ({expected_machine}), found {e_machine}")

    return True


def validate_aarch64(file_path: str) -> bool:
    return validate_arch(file_path, "arm64")


def validate_x86_64(file_path: str) -> bool:
    return validate_arch(file_path, "x86_64")


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print("Usage: elf_arch.py <binary_path> [arm64|x86_64]")
        sys.exit(1)

    arch = sys.argv[2] if len(sys.argv) >= 3 else "arm64"
    try:
        if validate_arch(sys.argv[1], arch):
            _, label = ARCH_MAP[arch.strip().lower()]
            print(f"[OK] Architecture is {label}")
            sys.exit(0)
    except Exception as e:
        print(f"[FAIL] {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
