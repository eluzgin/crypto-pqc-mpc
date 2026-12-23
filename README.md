# crypto-pqc_mpc

A C++20 library for **post-quantum multi-party computation**: n-party threshold
**ML-DSA (FIPS 204)** signing. The parties jointly hold an ML-DSA key and produce
signatures without ever reconstructing it. Public keys and signatures are standard
FIPS 204 objects. They verify with any ML-DSA verifier, OpenSSL ≥ 3.5 included,
with no changes on the verifier side.

The protocol is **Triptych** (Li, Liu, Wang, Yang, Yu, Zhang, *"Triptych: Scalable
Threshold ML-DSA with Low Online Communication"*, IACR ePrint 2026/3084). The API
is modeled on Unbound's `blockchain-crypto-mpc` library: the library never touches
the network. Each protocol instance consumes and emits messages, and the caller
transports them.

| Property | Value |
|---|---|
| Parameter sets | ML-DSA-44, ML-DSA-65, ML-DSA-87 |
| Parties | n ≥ 2, n-of-n (all parties sign) |
| Corruption | malicious, up to n−1 parties, security with (selective) abort |
| Online phase | 4 rounds per signing attempt, message-dependent only |
| Offline phase | message-independent presignatures (GMW + authenticated garbling) |
| Preprocessing | dealer-free bits and AND triples: ML-KEM base OTs, KOS OT extension, WRK TinyOT |
| Dependencies | none (Keccak/SHA-3/SHAKE, ML-DSA and ML-KEM implemented in-tree) |

> **Status: research prototype.** The library has not been audited. Random bits
> and AND triples can now be generated without a dealer, but edaBits still come
> from one (see [Security](#security-model-and-limitations)). Do not use it to
> protect real assets yet.

## Build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
```

```bash
cmake --build build -j
```

```bash
cd build && ctest --output-on-failure
```

Options:

* `-DPQMPC_LAMBDA_BITS=256`: 256-bit garbling labels and TinyOT MACs (the default is
  128, as in the paper). Use 256 for a margin against Grover-type key search on
  the symmetric part.
* `-DPQMPC_BUILD_TESTS=OFF`, `-DPQMPC_BUILD_EXAMPLES=OFF`.

The `openssl_interop` test runs when an OpenSSL with ML-DSA support is found. It
signs with the threshold protocol and verifies the result with
`openssl pkeyutl -verify`.

## Quick start

```cpp
#include "pqc_mpc/pqc_mpc.h"
using namespace pqc_mpc;

const auto L = mldsa::Level::ML_DSA_44;
const uint32_t n = 3;
auto dealer = tmldsa::make_dealer(L, n);  // correlated-randomness provider

// 1. Distributed key generation (one protocol object per party).
std::vector<std::unique_ptr<tmldsa::KeyGenProtocol>> kg;
for (uint32_t i = 0; i < n; ++i)
  kg.push_back(std::make_unique<tmldsa::KeyGenProtocol>(L, dealer->endpoint(i)));
run_local({kg[0].get(), kg[1].get(), kg[2].get()});  // in-memory transport
auto share0 = kg[0]->key_share();                     // persist with share0->serialize()

// 2. Sign: presign + 4-round online phase, repeated until an attempt succeeds.
Bytes msg = {'h', 'i'};
std::vector<std::unique_ptr<tmldsa::SignProtocol>> sp;
for (uint32_t i = 0; i < n; ++i)
  sp.push_back(std::make_unique<tmldsa::SignProtocol>(kg[i]->key_share(), dealer->endpoint(i), msg));
run_local({sp[0].get(), sp[1].get(), sp[2].get()});

// 3. Standard FIPS 204 verification.
bool ok = mldsa::verify(L, share0->pk, msg.data(), msg.size(), sp[0]->signature());
```

Across machines, drive each party's protocol yourself:

```cpp
auto out = proto.start();                 // std::vector<Message>
// send each m in out to party m.to (m.serialize()), receive bytes b ...
out = proto.step({Message::deserialize(b)});
// ... until proto.finished(). step() throws pqc_mpc::Error on failure;
// ErrorCode::Abort means a MAC or consistency check caught a deviating party.
```

To keep the online latency at 4 rounds, run `PresignProtocol` ahead of time and
pass its `Presignature` to `SignOnlineProtocol` when the message arrives. An attempt
can be *rejected*, as in ML-DSA itself (about 4.3 attempts per signature for
ML-DSA-44). On rejection, run another presign and online attempt. Each
presignature is single-use.

### Dealer-free preprocessing

Random bits and AND triples can come from the parties themselves rather than
from `TrustedDealer`:

```cpp
// Once per party set: post-quantum base OTs (ML-KEM). Persist setup->serialize().
pre::SetupProtocol setup(n, me, {mldsa::Q, tmldsa::tparams(L).p});
// ... drive it like any protocol, then:
std::shared_ptr<ot::OtSetup> S = setup.setup();

// Before signing: produce material (about 457k triples per ML-DSA-44 presign attempt).
pre::PreprocessProtocol prep(S, /*bits=*/90000, /*triples=*/700000);
// ... drive it, then hand the store to the threshold protocols:
auto store = prep.result();                    // a CorrelatedRandomness
store->set_fallback(edabit_provider);          // edaBits: not dealer-free yet
tmldsa::PresignProtocol presign(key_share, store);
```

edaBits have no dealer-free protocol yet. Until they do, `set_fallback` must
point at a provider that uses the same keys (`TrustedDealer::create_with_keys`),
and that provider remains a trusted party.

`examples/demo.cpp` (`build/pqc_mpc_demo 44 3 "message" outdir`) prints timings
and writes `pk.der`, `msg.bin` and `sig.bin` for external verification.

## Mapping from the Unbound library

| Unbound `blockchain-crypto-mpc` | crypto-pqc_mpc |
|---|---|
| `MPCCryptoShare`, `shareToBuf/FromBuf` | `tmldsa::KeyShare`, `serialize()/deserialize()` |
| `MPCCryptoContext`, `MPCCrypto_step` | `Protocol::start()/step()` |
| `MPCCryptoMessage`, `messageToBuf/FromBuf` | `Message::serialize()/deserialize()` |
| `initGenerateEddsaKey` / `initGenerateEcdsaKey` | `tmldsa::KeyGenProtocol` |
| `initEddsaSign` / `initEcdsaSign` | `tmldsa::SignProtocol`, or `PresignProtocol` + `SignOnlineProtocol` |
| `verifyEddsa` / `verifyEcdsa` | `mldsa::verify` (FIPS 204) |
| 2 parties (peer 1, peer 2) | n parties; party 0 evaluates the garbled circuit |
| OT + garbled circuits, Paillier | TinyOT/BDOZ MACs, GMW, WRK authenticated garbling: no number-theoretic assumptions |

Refresh, backup and BIP32 derivation have no counterpart yet (see the limitations below).

## Layout

```
include/pqc_mpc/
  keccak.h  random.h        SHA-3 / SHAKE, OS entropy, SHAKE PRG
  mldsa.h                   FIPS 204 ML-DSA (keygen/sign/verify + ring arithmetic)
  mlkem.h                   FIPS 203 ML-KEM (for the base OTs)
  ot.h                      ML-KEM base OT, KOS correlated OT extension, GF(2^lambda)
  preprocess.h              dealer-free aBits, AND triples, preprocessed store
  shares.h                  authenticated Boolean (TinyOT) and arithmetic (BDOZ) shares
  dealer.h                  CorrelatedRandomness interface, TrustedDealer
  protocol.h                coroutine round engine, Message, run_local
  circuit.h                 circuit builder with constant folding, plaintext evaluator
  mpc.h                     checked openings, SIMD GMW, bounded edaBits
  garble.h                  multi-party authenticated garbling (WRK)
  tmldsa.h                  Triptych: parameters, circuits, KeyGen/Presign/Sign
docs/DESIGN.md              protocol walkthrough, mapping to the paper, security notes
```

## Security model and limitations

1. **Correlated randomness: partly dealer-free.** Protocols draw authenticated
   bits, AND triples and edaBits from a `CorrelatedRandomness` provider (the
   paper's F_Corr).
   * Bits and AND triples: `pre::PreprocessProtocol` generates them among the
     parties, secure against n−1 malicious parties. It uses ML-KEM base OTs, KOS
     OT extension and WRK leaky-AND triples with bucketing.
   * edaBits (values shared both mod q or p and as bits): still dealer-supplied.
     A dealer that issues edaBits knows the MAC keys and, through the edaBit that
     masks y, can recover the signing key. This is not yet dealer-free threshold
     security. Next step: arithmetic MACs by OT-based oblivious linear
     evaluation, then edaBits following Escudero et al. (CRYPTO 2020).
   * The bundled `TrustedDealer` (the paper's evaluation setting) stays as the
     reference provider.
2. **Proof scope.** The paper proves UC security against classical adversaries
   in the random-oracle model, under MSIS/MLWE. The MACs are
   information-theoretic. Garbling and openings are hash-based (SHAKE-256) with
   λ-bit labels: build with `PQMPC_LAMBDA_BITS=256` for extra margin.
3. **Transport.** Messages must travel over authenticated, confidential
   channels between every pair of parties (for example PQ hybrid TLS). There is
   no broadcast channel: a cheating party can make some honest parties abort
   while others finish (selective abort, as in the paper).
4. **n-of-n only.** Every party must take part in each signature. There is no
   t-of-n access structure yet.
5. **Presignatures** are single-use and in-memory only. Reusing one would leak
   the key, and the library enforces single use per object.
6. **Not yet ported from Unbound:** key-share refresh, backup and BIP32. Not
   constant-time throughout, especially the reference ML-DSA arithmetic and the
   garbled-circuit evaluation. Not audited.
7. **Preprocessing cost.** Dealer-free triples cost about 520 bytes of traffic
   each at n = 2. That comes to about 356 MB and 7 s per ML-DSA-44 presign
   attempt on one machine (WRK-style, no silent OT). Silent OT (Ferret) and
   newer triple protocols would cut this substantially.
8. **Efficiency.** C_post matches the paper's AND counts exactly (18,431 /
   28,159 / 34,559). C_pre uses a generic divider for Decompose, 356 ANDs per
   low-bit coefficient against the paper's hand-optimized 229, so the offline
   phase is somewhat larger than reported.

## License

Copyright the authors. The Unbound library in `../blockchain-crypto-mpc` (GPLv3 /
proprietary) was used only as an architectural reference. No code was copied from it.
