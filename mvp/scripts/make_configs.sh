#!/bin/sh
# Writes node<i>.conf for N parties on one host (ports 7100+i mesh, 7200+i control).
#   make_configs.sh <demo-dir> <parties> [iknp|silent]
set -eu
DIR="$1"
N="$2"
COT="${3:-iknp}"
mkdir -p "$DIR"
i=0
while [ "$i" -lt "$N" ]; do
  F="$DIR/node$i.conf"
  {
    echo "# party $i"
    echo "id = $i"
    echo "listen = 127.0.0.1:$((7100 + i))"
    echo "control = 127.0.0.1:$((7200 + i))"
    j=0
    while [ "$j" -lt "$N" ]; do
      [ "$j" -ne "$i" ] && echo "peer = $j 127.0.0.1:$((7100 + j))"
      j=$((j + 1))
    done
    echo "ca = certs/ca.crt"
    echo "cert = certs/node$i.crt"
    echo "key = certs/node$i.key"
    echo "data_dir = data/node$i"
    echo "level = 44"
    echo "cot = $COT"
    echo "threads = 4"
    echo "approval = auto"
    echo "policy.max_amount = 1000000"
    echo "policy.assets = USDC,ETH,BTC"
  } > "$F"
  i=$((i + 1))
done
echo "configs in $DIR"
