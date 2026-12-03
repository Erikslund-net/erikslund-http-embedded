#!/usr/bin/env bash
set -euo pipefail

# Build and test against Debian's OpenSSL 3.5 LTS, the oldest release the library supports.
: "${BUILD_DIR:=/build/lts-openssl-cmake}"

apt-get update
apt-get install -y --no-install-recommends libssl-dev
rm -rf /var/lib/apt/lists/*

export BUILD_DIR
export TLS=ON
# FindOpenSSL reads OPENSSL_ROOT_DIR, so this overrides the image's newest OpenSSL.
export OPENSSL_ROOT_DIR=/usr
/usr/local/bin/build-entrypoint.sh "$@"

echo "==> verify the tests linked the 3.5 LTS, not the image's newest OpenSSL"
# Capture first to avoid a pipefail/SIGPIPE false result from grep -q.
linked=$(ldd "$BUILD_DIR/tests/erikslund_http_tests")
if ! grep -qE 'libssl\.so\.3 => /(usr/)?lib/x86_64-linux-gnu/' <<<"$linked"; then
    echo "==> FAIL: the tests did not link Debian's OpenSSL 3.5 LTS"
    grep -E 'libssl|libcrypto' <<<"$linked" || true
    exit 1
fi

echo "==> OK: built and tested against the OpenSSL 3.5 LTS"
