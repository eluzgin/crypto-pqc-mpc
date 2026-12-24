# Changelog

## Unreleased: review fixes (branch `improvements`)

From a correctness review of the dealer-free layer.

### Fixed
- **Stream counters advance before sending.** `ot::cot_extend_all` and
  `ot::auth_inputs` used to bump their per-peer counters only after a
  successful finish, so a failed or abandoned run would reuse the same PRG
  streams with new secrets. They are now reserved before the first message.
- **A failed run retires the setup.** Any failure in setup or preprocessing
  sets `OtSetup::retired`; a retired setup refuses all further use
  (`ErrorCode::State`). This stops a cheater from learning a long-term MAC key
  a bit at a time over repeated aborted runs.

### Changed
- `OtSetup` serialization is now version 3 (adds the retired flag); setups
  saved by earlier versions must be regenerated.

### Known limitations (from the review, not yet addressed)
- After a retired setup, key shares made under it should be replaced too;
  there is no key-share refresh yet, so this means a new key.
- The KOS15 check has a known proof gap; `ot::auth_inputs` lacks a
  MASCOT-style consistency check.
- A failure that only shows up in a later protocol (a MAC-checked opening
  during presign or signing) does not retire the setup.
- The 40-bit statistical masks apply per value, and the 256-bit build still
  uses 128-bit-strength hashes in places.
- Deserializers need size and consistency hardening.

## Unreleased: dealer-free preprocessing (branch `dealer-free`)

No trusted dealer is needed any more: the parties generate random bits, AND
triples and edaBits themselves, secure against n−1 malicious parties and
post-quantum throughout. Key generation and signing have been run end to end
with no dealer.

### Added
- **ML-KEM (FIPS 203)**, `mlkem.h`: ML-KEM-512/768/1024. Keys match OpenSSL 3.6
  byte for byte, and encapsulation interoperates in both directions.
- **Post-quantum base OT**, `ot.h`: Masny–Rindal-style OT over ML-KEM, run once
  per party set and persisted as `OtSetup`. Each party chooses its own MAC keys
  Δ and α.
- **OT extension**: IKNP correlated OT with the KOS15 consistency check over
  GF(2^λ), using carry-less-multiply instructions where available.
- **TinyOT triples**, `preprocess.h`, following WRK17: authenticated bits with
  a cross-peer consistency check, leaky AND triples with a committed batch
  check, and random bucketing.
- **Arithmetic MACs** (`ot::auth_inputs`): COPE-style authenticated inputs mod
  q and p over extra base OTs chosen by the α bits (MASCOT orientation).
- **edaBits** (`pre::make_edabits`): Boolean-to-Z_m conversion with
  authenticated private masks, full-range values by rejection, verification by
  bucketing, and small-range values checked against verified ones.
- **Request API**: `PreprocessProtocol(setup, Request)` produces bits, triples
  and edaBit kinds into a `PreprocessedRandomness` store (serialization v2,
  now with edaBit pools). `UsageRecorder` sizes a `Request` from a dry run.
- **TurboSHAKE128** (RFC 9861) for OT-layer hashing and PRGs, and an unrolled
  Keccak permutation (`keccak_p1600`).
- `TrustedDealer::create_with_keys` for hybrid tests.
- Tests:
  - ML-KEM round-trips; GF(2^λ) field laws; bit-matrix transpose;
  - base OT and COT relations; KOS rejecting a bad receiver;
  - triples for n = 2 and 3; flipped half-AND bits caught;
  - GMW and garbling on dealer-free material;
  - COPE relations; edaBit values, bits and ranges for n = 2 and 3;
  - inconsistent conversion masks caught (checker and small-range paths);
  - TurboSHAKE128 test vector;
  - threshold ML-DSA-44 on dealer-free bits and triples (`--slow`);
  - fully dealer-free ML-DSA-44 key generation and signature (`--heavy`,
    or `ctest` after configuring with `-DPQMPC_HEAVY_TESTS=ON`).
- `ctest` suite `openssl_mlkem_interop`, with `scripts/openssl_mlkem_interop.sh`
  and `tests/kemtool.cpp`.

### Changed
- `OtSetup` serialization is now version 2 (arithmetic base OTs).
- README and `docs/DESIGN.md` §6 describe the full preprocessing and its cost.

### Known limitations
- **Cost:** one ML-DSA-44 presign attempt needs about 2.3 min and 6 GB of
  traffic at n = 2, so roughly 10 min and 25 GB per signature. Silent OT and
  larger batches would cut this.
- **Review:** the bucket size B = ⌈1 + ρ/log₂N⌉ (triples and edaBits) and the
  composition of the preprocessing protocols need checking by a cryptographer.
- The cross-peer aBit consistency check and COPE's selective-failure behaviour
  have no fault-injection tests yet.

## 0.1.0: initial version
- C++20 n-party threshold ML-DSA (FIPS 204) using the Triptych protocol: DKG,
  presign, and a 4-round online phase.
- In-tree Keccak/SHA-3 and ML-DSA, interoperable with OpenSSL.
- Trusted dealer for correlated randomness.
