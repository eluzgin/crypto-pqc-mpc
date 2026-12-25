# pqmpc MVP: 3 parties sign a transaction over the network

This MVP shows the `crypto-pqc-mpc` library doing what it is for: several
parties, each holding only a share of an ML-DSA private key, approve and sign a
transaction together over the network. No party ever holds the whole key, and
the result is a standard FIPS 204 signature that OpenSSL verifies.

The MVP is separate from the library. It lives in `mvp/`, builds the library
from the parent directory unchanged, and adds only networking, a node daemon
and a command-line tool.

## What it shows

- **No single point of compromise.** Key generation is distributed and
  dealer-free, and every signature needs all parties (n-of-n). The code is
  general n-of-n; the demo runs 3 parties.
- **Each party decides for itself.** Every party checks every transaction
  against its own policy (amount limit, assets, recipients). It can also
  require its operator's manual approval. If one party refuses, the
  transaction cannot be signed.
- **Post-quantum end to end:**
  - **Links between parties:** TLS 1.3 with the hybrid X25519MLKEM768 key
    exchange and ML-DSA-65 certificates on both sides; no classical-only group
    or signature is offered.
  - **Inside the protocol:** base OTs on ML-KEM-768; the OT extension and
    checks use hashing only (default `cot = iknp`).
  - **Output:** a standard ML-DSA-44 signature (65 and 87 are configurable).

## Build

Needs a C++20 compiler, CMake ≥ 3.16 and OpenSSL ≥ 3.5 (for ML-KEM groups and
ML-DSA certificates in TLS). On macOS: `brew install openssl@3`.

```bash
cmake -S mvp -B mvp/build && cmake --build mvp/build -j 8
```

## Quick start: 3 parties on one machine

```bash
mvp/scripts/demo_local.sh
```

The script:
1. creates a demo CA and three node certificates, all ML-DSA-65;
2. writes three configs, with party 2 allowed at most 500000 per transaction;
3. starts the three parties as separate processes;
4. runs setup and dealer-free key generation;
5. signs a 125000 USDC transfer, then verifies the signature with `pqmpc` and
   with OpenSSL;
6. asks for a 750000 USDC transfer, which party 2's policy refuses, so it
   cannot be signed.

Party logs are in `mvp/demo/node*.log` and state is in `mvp/demo/data/`.
Run the script again to reuse the existing setup and key. Pass `silent` as
the second argument to use silent OT (see Costs).

## Running on three machines

1. **Certificates.** Each party needs a certificate with common name
   `pqmpc-node-<id>`, issued by a CA all parties trust.
   `scripts/gen_certs.sh <dir> 3` makes a demo CA and all three certificates
   in one place. In a real deployment, each party creates its own key and
   sends only a certificate request.
2. **Config, one per party.** Start from `scripts/make_configs.sh` output and
   change the addresses:
   ```ini
   id = 0
   listen = 0.0.0.0:7100          # party-to-party TLS; open this port to the peers
   control = 127.0.0.1:7200       # local operator port; loopback only
   peer = 1 203.0.113.11:7100
   peer = 2 203.0.113.12:7100
   ca = certs/ca.crt
   cert = certs/node0.crt
   key = certs/node0.key
   data_dir = data/node0
   level = 44                     # ML-DSA-44 | 65 | 87 (same on all parties)
   cot = iknp                     # iknp | silent (same on all parties)
   threads = 4
   approval = auto                # auto: policy only; manual: operator approves each transaction
   policy.max_amount = 1000000
   policy.assets = USDC,ETH,BTC   # empty: any
   policy.allow_to =              # empty: any recipient
   auto_presign = 0               # >0 on ONE party: keep this many presignatures ready
   ```
3. **Start every party:** `pqmpc node node0.conf`. The party with the higher
   id dials, and connections come back up automatically after a restart.
4. **Run the operations from any party's machine:**
   ```bash
   pqmpc ctl 127.0.0.1:7200 setup      # once: base OTs between every pair
   pqmpc ctl 127.0.0.1:7200 keygen     # once: distributed key generation
   pqmpc ctl 127.0.0.1:7200 sign tx.json
   ```

## Commands

| Command | What it does |
|---|---|
| `pqmpc node <config>` | Runs one party. |
| `pqmpc ctl <addr> status` | Shows peers, setup, key, presignatures and pending approvals. |
| `pqmpc ctl <addr> setup` | Base OTs between every pair (seconds). |
| `pqmpc ctl <addr> keygen` | Dealer-free key generation. Each party stores its share in `key.bin` and the public key in `pubkey.bin` and `pubkey.der`. |
| `pqmpc ctl <addr> presign [n]` | Makes n presignatures ahead of time. |
| `pqmpc ctl <addr> sign <tx.json>` | Review by every party, then signing attempts until one succeeds. |
| `pqmpc ctl <addr> approve <id>` / `deny <id>` | Answers a request on a party with `approval = manual`; the request id is in its log and in `status`. |
| `pqmpc verify <pubkey.bin> <tx.json\|.msg> <.sig>` | Checks a signature. |
| `pqmpc canon <tx.json>` | Prints the exact bytes that are signed. |

Every party writes each signature it helped make to
`data/node<i>/signed/<txid>.msg` and `.sig`. To check one with OpenSSL:

```bash
openssl pkeyutl -verify -pubin -inkey data/node0/pubkey.der -keyform DER -rawin \
  -in data/node0/signed/<txid>.msg -sigfile data/node0/signed/<txid>.sig
```

## Transactions

A transaction is a flat JSON object with string or integer values. The
required fields are `to`, `asset` and `amount` (an integer in minor units),
for example:

```json
{ "from": "treasury", "to": "acme-supplies", "asset": "USDC", "amount": 125000, "nonce": 1 }
```

The signature is over a canonical encoding, not over the JSON text: the
header `PQMPC-TX-v1` and then one sorted `key=value` line per field. Every
party checks and signs exactly the same bytes.

## How signing works

For how the key is split and why it is never assembled, see the library
README, section [Multi-party computation](../README.md#multi-party-computation).

1. **Review.** The coordinator, which is the party that received the request,
   sends the transaction to every party. Each checks its policy and, if
   configured, waits for its operator. Any refusal ends the request.
2. **Presign.** If no presignature is ready, all parties run one:
   dealer-free preprocessing (OT extension, AND triples, edaBits), then the
   offline signing phase. This is the expensive part, and it does not depend
   on the transaction.
3. **Online signing.** The online phase takes 4 rounds and finishes in
   milliseconds of computation. ML-DSA rejects about 3 attempts in 4. Each
   attempt uses up its presignature, so the coordinator retries with the next
   one until an attempt succeeds.

Each operation is agreed before it runs: the coordinator proposes, every
party checks the proposal against its own state and policy, and only after
all accept does anyone start. A presignature is never used twice; once its
attempt starts, it is deleted whatever the outcome.

## Costs (ML-DSA-44, 3 parties as 3 processes on one 14-core machine)

| | Key generation | One presign (one attempt) | Online signing |
|---|---|---|---|
| `cot = iknp` (default) | 45 s, 4.9 GB sent per party | 49 s, 5.1 GB per party, 333 rounds | 4 rounds, about 10 ms |
| `cot = silent` | 71 s, 0.62 GB per party | 77 s, 0.65 GB per party, 340 rounds | same |

A signature needs about 4 attempts on average; in the test runs it took 4, 2,
1 and 2. With all three parties on one machine, times are bound by the shared
CPU (silent OT computes more and sends less).

Over a real network:
- **Latency:** add rounds × round-trip time, so about 17 s per presign at
  50 ms.
- **Bandwidth:** add the transfer time, for example 5.1 GB at 1 Gbit/s is
  about 41 s, and 0.65 GB at 100 Mbit/s is about 52 s.

Traffic is almost all preprocessing. Over a real network, `cot = silent`
cuts it about 8×, but it adds the LPN assumption (see the
library README), so it is opt-in. `auto_presign` on one party keeps
presignatures ready, so a signing request only waits for the online phase.

## Limitations (MVP, not production)

- **Restarts lose presignatures.** They are kept in memory only, as the
  library requires, so a restart drops them; the next signing makes new ones.
- **Failed preprocessing means a new key.** A preprocessing run that fails
  retires the setup, and the key share is tied to it. Recovery is `setup` and
  then `keygen`, which gives a new public key; key-share refresh is not
  implemented yet.
- **Secrets on disk are not encrypted.** `key.bin` and `setup.bin` are written
  unencrypted; production needs encrypted storage or an HSM.
- **The control port has no authentication.** It accepts only local
  connections (127.0.0.1) and trusts any local user.
- **Aborts are not attributed.** A cheating party makes the run abort, but it
  is not identified. The protocol is n-of-n with no threshold.
- **Same-architecture parties only.** The wire framing uses the host byte
  order (little-endian on x86-64 and ARM64).
