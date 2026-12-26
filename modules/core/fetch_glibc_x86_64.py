#!/usr/bin/env python3
"""
fetch_glibc_x86_64.py - Ensures modules/core/glibc-x86_64/ contains Android-patched
Termux glibc x86_64 shared libraries and etc/ network configs.
"""
import hashlib
import io
import os
import shutil
import sys
import tarfile
import tempfile
import urllib.request

CORE_DIR = os.path.dirname(os.path.abspath(__file__))
GLIBC_X64_DIR = os.path.join(CORE_DIR, "glibc-x86_64")
GLIBC_ETC_SRC = os.path.join(CORE_DIR, "glibc", "etc")
USER_AGENT = "Antigravity-Android-GlibcFetch/1.0"

GLIBC_LIBS = [
    "ld-linux-x86-64.so.2",
    "libc.so.6",
    "libdl.so.2",
    "libm.so.6",
    "libnss_dns.so.2",
    "libnss_files.so.2",
    "libpthread.so.0",
    "libresolv.so.2",
    "librt.so.1",
]
GCC_LIBS = ["libgcc_s.so.1"]

TERMUX_GLIBC_MIRRORS = [
    "https://packages-cf.termux.dev/apt/termux-glibc",
    "https://packages.termux.dev/apt/termux-glibc",
]

PINNED = {
    "glibc": (
        "pool/stable/g/glibc/glibc_2.44_x86_64.deb",
        "d5b59a9b4612ee7d3dcf905dcda752abcee1777d475b5cfbc40e04dbe461344e",
    ),
    "gcc-libs-glibc": (
        "pool/stable/g/gcc-libs-glibc/gcc-libs-glibc_14.2.1-1_x86_64.deb",
        "2b4a8d1e377b6b619a8c20f5ed0742291f06675ec16c7891a029d10b74008908",
    ),
}


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1048576):
            h.update(chunk)
    return h.hexdigest().lower()


def _download_deb(pkg: str, dest: str) -> str:
    rel, expected_sha = PINNED[pkg]
    last_err = None
    for base in TERMUX_GLIBC_MIRRORS:
        url = f"{base}/{rel}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=180) as r, open(dest, "wb") as out:
                shutil.copyfileobj(r, out, 1048576)
            actual = _sha256_file(dest)
            if actual != expected_sha:
                raise RuntimeError(f"SHA mismatch for {pkg}: {actual} != {expected_sha}")
            return dest
        except Exception as e:
            last_err = e
    raise RuntimeError(f"Failed downloading {pkg}: {last_err}")


def _read_deb_data_tar(deb_path: str) -> bytes:
    with open(deb_path, "rb") as f:
        if f.read(8) != b"!<arch>\n":
            raise ValueError(f"Invalid deb archive: {deb_path}")
        while True:
            hdr = f.read(60)
            if len(hdr) < 60:
                break
            name = hdr[:16].decode("ascii").strip().rstrip("/")
            size = int(hdr[48:58].decode("ascii").strip())
            data = f.read(size)
            if size % 2 == 1:
                f.read(1)
            if name.startswith("data.tar"):
                return data
    raise RuntimeError(f"data.tar missing in {deb_path}")


def _extract_libs(deb_path: str, wanted: list, out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    files, links = {}, {}
    with tarfile.open(fileobj=io.BytesIO(_read_deb_data_tar(deb_path)), mode="r:*") as tf:
        for m in tf.getmembers():
            bn = os.path.basename(m.name)
            if m.isfile():
                src = tf.extractfile(m)
                if src is not None:
                    files[bn] = src.read()
            elif m.issym():
                links[bn] = m.linkname

    def resolve(name: str, depth: int = 0) -> bytes:
        if depth > 10:
            raise RuntimeError(f"Symlink loop resolving {name}")
        if name in files:
            return files[name]
        if name in links:
            return resolve(os.path.basename(links[name]), depth + 1)
        raise FileNotFoundError(f"{name} not found in {deb_path}")

    for lib in wanted:
        dst = os.path.join(out_dir, lib)
        with open(dst, "wb") as f:
            f.write(resolve(lib))
        os.chmod(dst, 0o755)


# Android 13+ x86_64 seccomp traps SYS_access (21) with SIGSYS before --preload runs.
# ld-linux-x86-64.so.2's only caller of __access checks /etc/ld.so.preload; returning -ENOENT
# avoids SIGSYS during dynamic linker startup.
LD_ACCESS_RAW = bytes.fromhex("f30f1efab8150000000f05")     # endbr64; mov $0x15, %eax; syscall
LD_ACCESS_PATCHED = bytes.fromhex("48c7c0feffffff90909090") # mov $-2, %rax (-ENOENT); nop*4


def patch_ld_linux_access(ld_path: str) -> bool:
    """Idempotently patch __access in ld-linux-x86-64.so.2 to return -ENOENT."""
    with open(ld_path, "rb") as f:
        data = bytearray(f.read())
    c_raw = data.count(LD_ACCESS_RAW)
    c_pat = data.count(LD_ACCESS_PATCHED)
    if c_raw == 0 and c_pat == 1:
        return False
    if c_raw != 1:
        raise RuntimeError(f"Unexpected __access signature count in {ld_path}: raw={c_raw}, patched={c_pat}")
    idx = data.find(LD_ACCESS_RAW)
    data[idx:idx + len(LD_ACCESS_RAW)] = LD_ACCESS_PATCHED
    with open(ld_path, "wb") as f:
        f.write(data)
    os.chmod(ld_path, 0o755)
    print(f"[fetch-glibc-x86_64] Patched __access (SYS_access -> -ENOENT) in {ld_path}")
    return True


def ensure_glibc_x86_64(out_dir: str = GLIBC_X64_DIR) -> str:
    required = GLIBC_LIBS + GCC_LIBS
    ld_path = os.path.join(out_dir, "ld-linux-x86-64.so.2")
    if all(os.path.isfile(os.path.join(out_dir, f)) for f in required) and os.path.isdir(os.path.join(out_dir, "etc")):
        patch_ld_linux_access(ld_path)
        return out_dir

    print(f"[fetch-glibc-x86_64] Populating {out_dir} from Termux glibc x86_64 repo...")
    with tempfile.TemporaryDirectory(prefix="agy_glibc_x64_") as tmp:
        glibc_deb = _download_deb("glibc", os.path.join(tmp, "glibc.deb"))
        gcc_deb = _download_deb("gcc-libs-glibc", os.path.join(tmp, "gcc-libs.deb"))
        _extract_libs(glibc_deb, GLIBC_LIBS, out_dir)
        _extract_libs(gcc_deb, GCC_LIBS, out_dir)
        if os.path.isdir(GLIBC_ETC_SRC):
            shutil.copytree(GLIBC_ETC_SRC, os.path.join(out_dir, "etc"), dirs_exist_ok=True)
    patch_ld_linux_access(ld_path)
    print(f"[fetch-glibc-x86_64] Ready: {out_dir}")
    return out_dir


if __name__ == "__main__":
    ensure_glibc_x86_64()
    sys.exit(0)
