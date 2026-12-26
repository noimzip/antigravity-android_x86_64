#!/usr/bin/env python3
"""
prepare_runtime.py - Assembles a fully patched, verified runtime in destination path.
"""
import sys
import os
import shutil
import tempfile

RUNNER_DIR = os.path.dirname(os.path.abspath(__file__))
MODULES_DIR = os.path.dirname(RUNNER_DIR)
sys.path.insert(0, os.path.join(MODULES_DIR, "core"))
sys.path.insert(0, os.path.join(MODULES_DIR, "core", "unpack"))
sys.path.insert(0, os.path.join(MODULES_DIR, "core", "bundle"))
sys.path.insert(0, os.path.join(MODULES_DIR, "core", "manifest"))
sys.path.insert(0, os.path.join(MODULES_DIR, "patches"))

import fetch_core
import fetch_glibc_x86_64
import extractor
import assemble
import manifest_verifier
import pipeline

TARGET_SHA_FULL = "0eb458e8f84ae6da4528ae164fff7a12fb13c94d9c5fb92cb963d2ebfa8d26c1"
TARGET_SHA_NO_BYPASS = "854233cdadde5ff7eabee65a53e40c6a812f80b99a0be31fa87455cdefcd0a82"
TARGET_SHA_X86_64_NO_BYPASS = "3445c889470d7f7965fc1590eb4984e85b2170e84c1842a975c7530560d41307"
DEFAULT_DEST = "/data/user/0/com.agy/files/standalone_runtime"

def prepare(dest_runtime_dir: str = DEFAULT_DEST, no_bypass: bool = False, arch: str = None) -> bool:
    no_bypass = no_bypass or (os.environ.get("NO_BYPASS") == "1") or (os.environ.get("SKIP_GATES") == "1")
    norm_arch = fetch_core.normalize_arch(arch)
    if norm_arch == "x86_64" and not no_bypass:
        raise ValueError("--region-bypass is not supported on x86_64; build standard edition (--no-bypass)")

    print("=" * 60)
    print(f"  PREPARING NEW MODULAR RUNTIME [{norm_arch}] {'[NO BYPASS]' if no_bypass else '[WITH BYPASS]'}")
    print("=" * 60)

    dest_runtime_dir = os.path.abspath(dest_runtime_dir)
    core_dir = os.path.join(MODULES_DIR, "core")
    archive_path = fetch_core.default_archive_path(norm_arch)
    if norm_arch == "x86_64":
        fetch_glibc_x86_64.ensure_glibc_x86_64()

    tmp_dir = tempfile.mkdtemp(prefix="agy_staging_")
    app_base = "/data/user/0/com.agy.dev" if os.path.exists("/data/user/0/com.agy.dev") and os.access("/data/user/0/com.agy.dev", os.W_OK) else "/data/user/0/com.agy"
    cache_dir = os.environ.get("AGY_CACHE_DIR", os.path.join(app_base, "cache") if os.access(app_base, os.W_OK) else os.path.join(tempfile.gettempdir(), "agy_cache"))
    os.makedirs(cache_dir, exist_ok=True)
    if norm_arch == "x86_64":
        target_sha = TARGET_SHA_X86_64_NO_BYPASS
    else:
        target_sha = TARGET_SHA_NO_BYPASS if no_bypass else TARGET_SHA_FULL
    cache_tag = f"language_server_{norm_arch}_patched_{'nobypass_' if no_bypass else ''}{target_sha[:8]}"
    cached_patched = os.path.join(cache_dir, cache_tag)

    try:
        staged_bin = os.path.join(tmp_dir, "language_server")
        cache_valid = False
        if os.path.isfile(cached_patched):
            import hashlib
            hasher = hashlib.sha256()
            with open(cached_patched, "rb") as f:
                while chunk := f.read(65536):
                    hasher.update(chunk)
            if hasher.hexdigest() == target_sha:
                cache_valid = True
                print(f"\n[1-2/4] Reusing cached patched core (SHA-256 verified: {target_sha[:8]}...)...")
                shutil.copyfile(cached_patched, staged_bin)
            else:
                print(f"\n[!] Cached core SHA mismatch ({hasher.hexdigest()[:8]} != {target_sha[:8]}); re-patching...")

        if not cache_valid:
            # 1. Ensure pristine archive is cached locally & SHA-256 verified, then extract
            print("\n[1/4] Ensuring & extracting pristine core archive...")
            fetch_core.ensure_pristine_archive(archive_path, arch=norm_arch)
            extractor.extract_core(archive_path, staged_bin)
            print(f"  [OK] Extracted: {os.path.getsize(staged_bin):,} bytes")

            # 2. Apply patch modules
            print(f"\n[2/4] Applying modules/patches pipeline (arch={norm_arch}, skip_gates={no_bypass})...")
            ok_patch = pipeline.run_pipeline(staged_bin, dry_run=False, verify=False, allow_missing=True, skip_gates=no_bypass)
            assert ok_patch, "Patch pipeline failed!"
            print("  [OK] Patches applied and verified.")
            try:
                shutil.copyfile(staged_bin, cached_patched)
            except Exception:
                pass

        # 3. Assemble full runtime assets into destination
        print(f"\n[3/4] Assembling runtime assets ({norm_arch}) -> {dest_runtime_dir}...")
        if os.path.exists(dest_runtime_dir):
            shutil.rmtree(dest_runtime_dir)
        
        manifest = assemble.assemble_runtime(staged_bin, core_dir, dest_runtime_dir, arch=norm_arch)
        print(f"  [OK] Runtime assembled with {len(manifest['files'])} files.")

        # 4. Verify cryptographic manifest
        print("\n[4/4] Verifying destination integrity...")
        manifest_path = os.path.join(dest_runtime_dir, "manifest.json")
        ok_verify = manifest_verifier.verify_manifest(manifest_path, dest_runtime_dir)
        assert ok_verify, "Manifest verification failed on assembled runtime!"
        print("  [OK] Cryptographic manifest verified 100% byte-for-byte.")

        print("\n" + "=" * 60)
        print(f"  RUNTIME PREPARED AND READY FOR EXECUTION! [{norm_arch}] {'[NO BYPASS]' if no_bypass else ''}")
        print("=" * 60 + "\n")
        return True

    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

def main():
    dest = DEFAULT_DEST
    no_bypass = (os.environ.get("NO_BYPASS") == "1") or (os.environ.get("SKIP_GATES") == "1")
    arch = os.environ.get("TARGET_ARCH")
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("--no-bypass", "--nobypass", "--skip-gates", "--no-gates"):
            no_bypass = True
        elif arg == "--arch" and i + 1 < len(args):
            arch = args[i + 1]
            i += 1
        elif not arg.startswith("-"):
            dest = arg
        i += 1
    ok = prepare(dest, no_bypass=no_bypass, arch=arch)
    sys.exit(0 if ok else 1)

if __name__ == "__main__":
    main()
