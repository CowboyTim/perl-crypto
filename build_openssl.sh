#!/usr/bin/env bash
# Builds OpenSSL 3.5 LTS (pinned, sha256 checked) as a static library into a prefix,
# for utils::crypt: `OPENSSL_PREFIX=<prefix> perl Makefile.PL && make`.
#
#   OPENSSL_PREFIX  install prefix          (default: ./openssl-3.5.9-install)
#   OPENSSL_TESTS=1 run the OpenSSL test suite after the build (slow)
#   CROSS_COMPILE   cross prefix, e.g. arm-linux-gnueabihf- (then OPENSSL_TARGET=linux-armv4)
#   OPENSSL_TARGET  Configure target (default: autodetect)
set -euo pipefail

VERSION=3.5.9
SHA256=603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a
URL=https://github.com/openssl/openssl/releases/download/openssl-$VERSION/openssl-$VERSION.tar.gz

HERE=$(cd "$(dirname "$0")" && pwd)
DL_DIR=$HERE/openssl-dl                       # the downloaded archive, nothing else
SRC_DIR=$HERE/openssl-$VERSION-build          # the unpacked source, built in place
PREFIX=${OPENSSL_PREFIX:-$HERE/openssl-$VERSION-install}

mkdir -p "$DL_DIR"
ARCHIVE=$DL_DIR/openssl-$VERSION.tar.gz
if [ ! -f "$ARCHIVE" ] || ! echo "$SHA256  $ARCHIVE" | sha256sum -c --status; then
    curl -fsSL -o "$ARCHIVE.part" "$URL"
    mv "$ARCHIVE.part" "$ARCHIVE"
fi
echo "$SHA256  $ARCHIVE" | sha256sum -c --quiet || { echo "sha256 mismatch: $ARCHIVE" >&2; exit 1; }

rm -rf "$SRC_DIR"
mkdir -p "$SRC_DIR"
tar -xzf "$ARCHIVE" -C "$SRC_DIR" --strip-components=1
cd "$SRC_DIR"

config=(--prefix="$PREFIX" --libdir=lib no-shared no-docs)
if [ -n "${CROSS_COMPILE:-}" ]; then
    config+=(--cross-compile-prefix="$CROSS_COMPILE")
fi
target=${OPENSSL_TARGET:-}
if [ -z "$target" ] && [ -n "${CROSS_COMPILE:-}" ]; then
    echo "CROSS_COMPILE needs OPENSSL_TARGET (e.g. linux-armv4)" >&2
    exit 1
fi

if [ -n "$target" ]; then
    ./Configure "$target" "${config[@]}"
else
    ./config "${config[@]}"
fi
make -j"$(nproc)"
if [ "${OPENSSL_TESTS:-0}" = 1 ]; then
    make test
fi
make install_sw
echo "OpenSSL $VERSION installed in $PREFIX (static: lib/libcrypto.a, lib/libssl.a)"
