#!/bin/sh
# Demo PKI: an ML-DSA-65 CA and one ML-DSA-65 certificate per party, with
# common name pqmpc-node-<id> (how parties identify each other).
#   gen_certs.sh <out-dir> <parties> [openssl]
# In a real deployment every party generates its own key and only sends a
# certificate request to the CA; the CA key stays offline.
set -eu
OUT="$1"
N="$2"
OPENSSL="${3:-}"
if [ -z "$OPENSSL" ]; then
  for c in /opt/homebrew/opt/openssl@3.6/bin/openssl /opt/homebrew/opt/openssl@3.5/bin/openssl openssl; do
    if command -v "$c" >/dev/null 2>&1 && "$c" list -signature-algorithms 2>/dev/null | grep -q ML-DSA-65; then
      OPENSSL="$c"
      break
    fi
  done
fi
[ -n "$OPENSSL" ] || { echo "need OpenSSL >= 3.5 (ML-DSA support)"; exit 1; }
mkdir -p "$OUT"
cd "$OUT"
EXT=$(mktemp)
trap 'rm -f "$EXT"' EXIT
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\n' > "$EXT"
"$OPENSSL" genpkey -algorithm ML-DSA-65 -out ca.key
"$OPENSSL" req -x509 -new -key ca.key -subj "/CN=pqmpc-demo-ca" -days 365 -out ca.crt \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign"
i=0
while [ "$i" -lt "$N" ]; do
  "$OPENSSL" genpkey -algorithm ML-DSA-65 -out "node$i.key"
  "$OPENSSL" req -new -key "node$i.key" -subj "/CN=pqmpc-node-$i" -out "node$i.csr"
  "$OPENSSL" x509 -req -in "node$i.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 \
    -extfile "$EXT" -out "node$i.crt" 2>/dev/null
  rm -f "node$i.csr"
  chmod 600 "node$i.key"
  i=$((i + 1))
done
chmod 600 ca.key
echo "certificates for $N parties in $OUT (CA: ca.crt)"
