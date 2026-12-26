#!/usr/bin/env bash
# build.sh -- pack the env workspace into APK assets (host build).
#   build.sh bootstrap   bootstrap-<arch>.zip -> bootstrap.tar.gz (symlinks+modes)
#   build.sh assets      stage pkg/overlay/bootstrap into dist/env (or dist-x86_64/env)
#   build.sh all
# Set TARGET_ARCH=x86_64 (default: arm64) to stage the x86_64 Bionic userspace.
set -eo pipefail

ENV_DIR="$(cd "$(dirname "$0")" && pwd)"
TARGET_ARCH="${TARGET_ARCH:-arm64}"
case "$TARGET_ARCH" in
    x86_64|x64|amd64) TARGET_ARCH="x86_64" ;;
    arm64|aarch64|arm64-v8a) TARGET_ARCH="arm64" ;;
    *) printf 'build: unsupported TARGET_ARCH: %s\n' "$TARGET_ARCH" >&2; exit 1 ;;
esac

if [ "$TARGET_ARCH" = "x86_64" ]; then
    ASSETS="${ASSETS:-$ENV_DIR/dist-x86_64}"
else
    ASSETS="${ASSETS:-$ENV_DIR/dist}"
fi

log() { printf 'build[%s]: %s\n' "$TARGET_ARCH" "$*" >&2; }

build_bootstrap_tar() {
    if [ "$TARGET_ARCH" = "x86_64" ]; then
        local zip="$ENV_DIR/bootstrap/bootstrap-x86_64.zip"
        local out="$ENV_DIR/bootstrap/bootstrap-x86_64.tar.gz"
        if [ ! -f "$zip" ]; then
            log "Downloading Termux bootstrap-x86_64.zip..."
            curl -fsSL "https://github.com/termux/termux-packages/releases/download/bootstrap-2026.12.20-r1%2Bapt.android-7/bootstrap-x86_64.zip" -o "$zip"
        fi
        local git_deb="$ENV_DIR/packages/git-x86_64.deb"
        local extra_args=()
        if [ -f "$git_deb" ]; then
            extra_args+=("--extra-deb" "$git_deb")
        fi
        python3 "$ENV_DIR/scripts/pack_bootstrap.py" --zip "$zip" --out "$out" "${extra_args[@]}"
        log "bootstrap-x86_64.tar.gz: $(du -h "$out" | cut -f1)"
        return 0
    fi

    local zip="$ENV_DIR/bootstrap/bootstrap-aarch64.zip"
    local out="$ENV_DIR/bootstrap/bootstrap.tar.gz"
    [ -f "$zip" ] || { log "missing $zip"; return 1; }
    local extra_args=()
    for deb in "$ENV_DIR/packages"/*.deb; do
        case "$(basename "$deb")" in
            *-x86_64.deb) continue ;;
        esac
        [ -f "$deb" ] && extra_args+=("--extra-deb" "$deb")
    done
    python3 "$ENV_DIR/scripts/pack_bootstrap.py" --zip "$zip" --out "$out" "${extra_args[@]}"
    log "bootstrap.tar.gz: $(du -h "$out" | cut -f1)"
}

build_bootstrap_arm_tar() {
    [ "$TARGET_ARCH" = "arm64" ] || return 0
    local zip="$ENV_DIR/bootstrap/bootstrap-arm.zip"
    local out="$ENV_DIR/bootstrap/bootstrap-arm.tar.gz"
    if [ ! -f "$zip" ]; then
        log "Downloading Termux bootstrap-arm.zip..."
        curl -sSL "https://github.com/termux/termux-packages/releases/download/bootstrap-2026.11.15-r1%2Bapt.android-7/bootstrap-arm.zip" -o "$zip" || true
    fi
    if [ -f "$zip" ]; then
        python3 "$ENV_DIR/scripts/pack_bootstrap.py" --zip "$zip" --out "$out"
        log "bootstrap-arm.tar.gz: $(du -h "$out" | cut -f1)"
    fi
}

pack_assets() {
    if [ "$TARGET_ARCH" = "x86_64" ]; then
        [ -f "$ENV_DIR/bootstrap/bootstrap-x86_64.tar.gz" ] || build_bootstrap_tar
        rm -rf "$ASSETS"; mkdir -p "$ASSETS/env/bootstrap"
        cp -a "$ENV_DIR/pkg"     "$ASSETS/env/pkg"
        cp -a "$ENV_DIR/overlay" "$ASSETS/env/overlay"
        local texec_x64="$ENV_DIR/overlay-x86_64/lib/libtermux-exec.so"
        [ -f "$texec_x64" ] || { log "missing x86_64 libtermux-exec.so at $texec_x64"; return 1; }
        cp -f "$texec_x64" "$ASSETS/env/overlay/lib/libtermux-exec.so"
        cp -f "$ENV_DIR/bootstrap/bootstrap-x86_64.tar.gz" "$ASSETS/env/bootstrap/bootstrap.tar.gz"
    else
        [ -f "$ENV_DIR/bootstrap/bootstrap.tar.gz" ] || build_bootstrap_tar
        [ -f "$ENV_DIR/bootstrap/bootstrap-arm.tar.gz" ] || build_bootstrap_arm_tar || true
        rm -rf "$ASSETS"; mkdir -p "$ASSETS/env/bootstrap"
        cp -a "$ENV_DIR/pkg"     "$ASSETS/env/pkg"
        cp -a "$ENV_DIR/overlay" "$ASSETS/env/overlay"
        cp -f "$ENV_DIR/bootstrap/bootstrap.tar.gz" "$ASSETS/env/bootstrap/"
        [ -f "$ENV_DIR/bootstrap/bootstrap-arm.tar.gz" ] && cp -f "$ENV_DIR/bootstrap/bootstrap-arm.tar.gz" "$ASSETS/env/bootstrap/" || true
    fi
    [ -f "$ENV_DIR/seed-packages.txt" ] && cp -f "$ENV_DIR/seed-packages.txt" "$ASSETS/env/seed-packages.txt" || true
    python3 "$ENV_DIR/scripts/make_manifest.py" "$ASSETS/env"
    log "assets -> $ASSETS"
    find "$ASSETS" -maxdepth 3 | sed 's/^/  /' >&2
}

case "${1:-all}" in
    bootstrap) build_bootstrap_tar; build_bootstrap_arm_tar ;;
    assets)    pack_assets ;;
    all)       pack_assets ;;
    *) printf 'usage: build.sh [bootstrap|assets|all]\n' >&2; exit 1 ;;
esac
