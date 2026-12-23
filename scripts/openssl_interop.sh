#!/bin/sh
# Verifies threshold-produced signatures with OpenSSL (>= 3.5, FIPS 204 ML-DSA).
#   openssl_interop.sh <pqc_mpc_demo> <openssl>
set -eu
DEMO="$1"
OPENSSL="$2"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

if ! "$OPENSSL" list -signature-algorithms 2>/dev/null | grep -q ML-DSA-44; then
  echo "skipping: $OPENSSL has no ML-DSA support"
  exit 0
fi

for L in 44 65 87; do
  mkdir -p "$TMP/$L"
  "$DEMO" "$L" 2 "interop test message for ML-DSA-$L" "$TMP/$L"
  "$OPENSSL" pkeyutl -verify -pubin -inkey "$TMP/$L/pk.der" -keyform DER -rawin \
    -in "$TMP/$L/msg.bin" -sigfile "$TMP/$L/sig.bin"
  # A modified message must be rejected.
  printf 'x' >> "$TMP/$L/msg.bin"
  if "$OPENSSL" pkeyutl -verify -pubin -inkey "$TMP/$L/pk.der" -keyform DER -rawin \
       -in "$TMP/$L/msg.bin" -sigfile "$TMP/$L/sig.bin" >/dev/null 2>&1; then
    echo "ERROR: OpenSSL accepted a signature on a modified message"
    exit 1
  fi
done
echo "OpenSSL interop: all levels OK"
