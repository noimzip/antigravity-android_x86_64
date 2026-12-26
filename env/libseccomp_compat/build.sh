#!/usr/bin/env bash
# build.sh - compile libseccomp_compat.so targeting x86_64 GNU/Linux
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
CC="${CC:-$(command -v x86_64-linux-gnu-gcc || command -v gcc || echo cc)}"
CFLAGS="-shared -fPIC -O2 -Wall -Wextra"

"$CC" $CFLAGS "$DIR/libseccomp_compat.c" -o "$DIR/libseccomp_compat.so"

mkdir -p "$DIR/../../modules/core/glibc-x86_64"
cp -f "$DIR/libseccomp_compat.so" "$DIR/../../modules/core/glibc-x86_64/libseccomp_compat.so"
echo "Built: $DIR/libseccomp_compat.so and synced to modules/core/glibc-x86_64/libseccomp_compat.so"
