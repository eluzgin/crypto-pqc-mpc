#!/bin/sh
# Whole MVP on one machine: 3 parties on localhost, each its own process with
# its own key share, talking over mutually authenticated PQ TLS.
#   demo_local.sh [demo-dir] [iknp|silent]
# Steps: certificates, configs, start the parties, setup, dealer-free keygen,
# sign a transaction (verified by pqmpc and by OpenSSL), then a transaction
# that one party's policy refuses.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
DIR="${1:-$HERE/demo}"
COT="${2:-iknp}"
BIN="$HERE/build/pqmpc"
if [ ! -x "$BIN" ]; then
  cmake -S "$HERE" -B "$HERE/build" >/dev/null && cmake --build "$HERE/build" -j 8 >/dev/null
fi
mkdir -p "$DIR"
DIR=$(cd "$DIR" && pwd)
[ -f "$DIR/certs/ca.crt" ] || "$HERE/scripts/gen_certs.sh" "$DIR/certs" 3
"$HERE/scripts/make_configs.sh" "$DIR" 3 "$COT" >/dev/null
# Party 2 has a stricter policy than the others.
sed -i.bak 's/^policy.max_amount = .*/policy.max_amount = 500000/' "$DIR/node2.conf" && rm -f "$DIR/node2.conf.bak"

step() { printf '\n=== %s\n' "$*"; }
ctl() { "$BIN" ctl "$@"; }

step "starting 3 parties (logs: $DIR/node*.log)"
PIDS=""
for i in 0 1 2; do
  (cd "$DIR" && exec "$BIN" node "node$i.conf") > "$DIR/node$i.log" 2>&1 &
  PIDS="$PIDS $!"
done
trap 'kill $PIDS 2>/dev/null || true' EXIT INT TERM
for _ in $(seq 1 30); do
  if ctl 127.0.0.1:7200 status 2>/dev/null | grep -q "1(up) 2(up)"; then break; fi
  sleep 1
done
ctl 127.0.0.1:7200 status

if ! ctl 127.0.0.1:7200 status | grep -q "setup: ready"; then
  step "setup: base OTs between every pair (ML-KEM-768)"
  ctl 127.0.0.1:7200 setup
fi
if ctl 127.0.0.1:7200 status | grep -q "key: none"; then
  step "keygen: dealer-free distributed key generation (no party ever holds the key)"
  ctl 127.0.0.1:7201 keygen
fi

cat > "$DIR/tx1.json" <<'TX'
{ "from": "treasury", "to": "acme-supplies", "asset": "USDC", "amount": 125000, "nonce": 1, "memo": "invoice 2026-118" }
TX
step "sign tx1 (125000 USDC), coordinated by party 0: all 3 parties must take part"
ctl 127.0.0.1:7200 sign "$DIR/tx1.json"

ID=$(ls -t "$DIR/data/node0/signed/"*.sig | head -1)  # the newest signature
MSG="${ID%.sig}.msg"
step "verify with pqmpc and with OpenSSL (standard FIPS 204 ML-DSA-44)"
"$BIN" verify "$DIR/data/node0/pubkey.bin" "$MSG" "$ID"
OPENSSL=""
for c in /opt/homebrew/opt/openssl@3.6/bin/openssl /opt/homebrew/opt/openssl@3.5/bin/openssl openssl; do
  if command -v "$c" >/dev/null 2>&1 && "$c" list -signature-algorithms 2>/dev/null | grep -q ML-DSA-44; then OPENSSL="$c"; break; fi
done
if [ -n "$OPENSSL" ]; then
  "$OPENSSL" pkeyutl -verify -pubin -inkey "$DIR/data/node0/pubkey.der" -keyform DER -rawin -in "$MSG" -sigfile "$ID"
fi

cat > "$DIR/tx2.json" <<'TX'
{ "from": "treasury", "to": "acme-supplies", "asset": "USDC", "amount": 750000, "nonce": 2 }
TX
step "sign tx2 (750000 USDC): party 2's policy allows at most 500000, so nobody can sign it"
if ctl 127.0.0.1:7200 sign "$DIR/tx2.json"; then echo "UNEXPECTED: tx2 was signed"; exit 1; fi

step "done; parties stopped (state kept in $DIR/data)"
