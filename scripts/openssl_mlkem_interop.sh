#!/bin/sh
# Cross-checks ML-KEM (used for the base OTs) against OpenSSL >= 3.5.
#   openssl_mlkem_interop.sh <pqc_mpc_kemtool> <openssl>
set -eu
TOOL="$1"
OPENSSL="$2"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
if ! "$OPENSSL" list -kem-algorithms 2>/dev/null | grep -q ML-KEM-768; then
  echo "skipping: $OPENSSL has no ML-KEM support"
  exit 0
fi
SEED=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
cd "$TMP"
for L in 512 768 1024; do
  "$OPENSSL" genpkey -algorithm ML-KEM-$L -pkeyopt hexseed:$SEED -out k.pem
  "$OPENSSL" pkey -in k.pem -pubout -out p.pem
  "$OPENSSL" pkey -in k.pem -pubout -outform DER -out p.der
  "$TOOL" $L keygen $SEED ek.bin
  tail -c "$(wc -c < ek.bin)" p.der | cmp -s - ek.bin || { echo "ML-KEM-$L: public key differs from OpenSSL"; exit 1; }
  "$OPENSSL" pkeyutl -encap -pubin -inkey p.pem -out oct.bin -secret oss.bin
  [ "$("$TOOL" $L decap $SEED oct.bin)" = "$(od -An -tx1 -v oss.bin | tr -d ' \n')" ] || { echo "ML-KEM-$L: decap mismatch"; exit 1; }
  K=$("$TOOL" $L encap $SEED ct.bin)
  "$OPENSSL" pkeyutl -decap -inkey k.pem -in ct.bin -secret ss.bin
  [ "$K" = "$(od -An -tx1 -v ss.bin | tr -d ' \n')" ] || { echo "ML-KEM-$L: OpenSSL decap mismatch"; exit 1; }
  echo "ML-KEM-$L: keys and encapsulation interoperate with OpenSSL"
done
