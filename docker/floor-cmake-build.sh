#!/usr/bin/env bash
set -euo pipefail

# Build and test with Debian's CMake 3.31, the oldest release the library supports.
: "${BUILD_DIR:=/build/floor-cmake}"

# The image has trixie-backports' newer CMake; step it down to trixie's own release.
apt-get update
apt-get install -y --no-install-recommends --allow-downgrades cmake/trixie cmake-data/trixie
rm -rf /var/lib/apt/lists/*

echo "==> verify Debian's CMake 3.31 is the one on PATH"
# Capture first to avoid a pipefail/SIGPIPE false result from grep -q.
version=$(cmake --version)
if ! grep -qE '^cmake version 3\.31\.' <<<"$version"; then
    echo "==> FAIL: expected CMake 3.31 on PATH, found:"
    echo "$version"
    exit 1
fi

export BUILD_DIR
/usr/local/bin/build-entrypoint.sh "$@"

echo "==> verify CMake 3.31 configured the build tree"
cache=$(cat "$BUILD_DIR/CMakeCache.txt")
if ! grep -qx 'CMAKE_CACHE_MAJOR_VERSION:INTERNAL=3' <<<"$cache" ||
        ! grep -qx 'CMAKE_CACHE_MINOR_VERSION:INTERNAL=31' <<<"$cache"; then
    echo "==> FAIL: CMake 3.31 did not configure $BUILD_DIR"
    exit 1
fi

echo "==> OK: built and tested with CMake 3.31, the oldest supported release"
