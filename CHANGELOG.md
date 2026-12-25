# Changelog

## Unreleased: silent OT and threading (branch `performance`)

### Added
- **Silent OT extension (opt-in).** `ot::CotMode::Silent` on the `OtSetup`
  makes preprocessing take its correlated OTs from a Ferret-style silent
  extension (`silent_ot.h`): GGM-tree single-point OTs with a malicious
  consistency check, then a public local linear code (LPN with regular
  noise). About 1 bit of traffic per OT instead of λ; four rounds per refill
  of 14.6 million OTs. The default stays `CotMode::Iknp`.
- **Conservative LPN parameters.** `LpnParams::standard()` is n = 2^24,
  k = 2^21, 2048 noise blocks: well above Ferret's published sets, which a
  2026 attack puts below 128 bits.
- **Worker threads.** `parallel_for` / `set_threads` (`parallel.h`), used by
  the silent extension, the leaky-AND hashing and the aBit consistency check.
- `ot::cot_extend_random` (IKNP with choice bits independent per peer) and
  `ot::cot_all` (the mode switch).

### Changed
- The aBit consistency check buckets bits by selector byte before folding:
  about a quarter of the block XORs, and threaded.
- The heavy test now has two variants, IKNP and silent OT.
- **Shorter leaky-AND check.** The per-triple check value is
  `kLeakyCheckBits` = 40 bits (5 bytes) per peer instead of a λ-bit block.
  Soundness becomes a statistical 2^-40 bound (one guess of 40 bits of the
  honest Δ for the whole run; a wrong guess aborts and retires the setup),
  the same level as the bucketing. No key length or assumption changes.
  The argument is in `docs/DESIGN.md` §6 and has not been checked against
  the literature; the constant can be raised to 64.
- New fault hook `corrupt_check` and test
  `leaky_and_check_catches_corrupt_check_value`.

### Fewer rounds
- **Chained coin tossing.** A coin costs one round instead of two: each
  party reveals its share together with a commitment to its next share.
- **Merged triple rounds.** The leaky-AND check and the bucket permutation
  share one coin, revealed with the echo of d; the bucket differences are
  opened with the check commitment. A triple chunk costs 9 rounds with
  silent OT (was 15) and 11 with IKNP (was 17). New test
  `triple_chunk_round_count`.
- **Larger chunks.** `kDefaultChunk` = 2^20 triples (bucket size 3 instead
  of 4), used by `Request::chunk` and as the cap for the edaBit triples.
- **`gmw_eval_multi`.** Several circuits evaluated side by side; AND layers
  of equal depth share one opening round. `gmw_eval` is the one-circuit
  case. New test `gmw_eval_multi_shares_rounds`.
- **edaBits in four phases.** Range test, conversions, checker buckets and
  small-range checks each run as one shared evaluation for all moduli and
  kinds, with one aBit call per run and one COPE call per modulus. The
  checker buckets are still verified before small-range values are checked
  against them.
- `PreprocessProtocol::rounds()` is printed by the heavy tests.

| Per presign attempt (silent OT) | Rounds | Traffic | Time |
|---|---|---|---|
| Before | 1926 | 632 MB | 53 s |
| After | 300 | 546 MB | 36 s |

With IKNP: 289 rounds, 4.2 GB, 41 s (was 5.0 GB, 59 s). Peak memory of the
silent heavy test: 14.8 GB for both parties (was 15.3 GB).

### Less memory
- **The store frees used material.** `PreprocessedRandomness` keeps bits
  and triples in the chunks they were added in (moved in, not copied) and
  frees a chunk once it is used up. Before, every `add_triples` copied the
  whole store and used triples were never freed, so the edaBit work store
  held every triple of the run. The saved format is unchanged. New test
  `store_chunks_in_order_and_serialize`.
- **Compact Boolean shares.** `BoolShares` stores n − 1 MAC and key rows
  instead of n (the owner's row was unused), halving share memory at
  n = 2. `row(j)` asserts j ≠ me in debug builds; `truncate()` shrinks in
  place, used to drop the aBit check bits without a copy. The serialized
  format is unchanged. New test `bool_shares_compact_rows`.
- **Silent OT pool in segments.** Each LPN instance's output is its own
  segment, handed out in order straight into the requested shares and
  freed when used up; one instance per refill instead of up to four.
- **Hardening:** `BoolShares::deserialize` bounds the element count by the
  input length before allocating.

| Silent heavy test, both parties | Peak heap | Peak resident | Presign attempt |
|---|---|---|---|
| Before | 11.1 GB | 14.0 GB | 38 s |
| After | 5.1 GB | 8.6 GB | 29 s |

With IKNP (the default) the peak heap is 4.3 GB for both parties (not
measured before) and a presign attempt takes about 34 s (was 41 s).
Traffic and rounds are unchanged.

### Measured (ML-DSA-44, 2 parties, one machine)
| Per presign attempt | Traffic | Time |
|---|---|---|
| Before this branch (IKNP, single-threaded) | 6.0 GB | 120 s |
| IKNP with threading and the faster aBit check | 6.0 GB | 57 s |
| Silent OT | 1.6 GB | 51 s |
| IKNP, with the shorter leaky-AND check | 5.0 GB | 59 s |
| Silent OT, with the shorter leaky-AND check | 0.63 GB | 53 s |

Key generation preprocessing with silent OT and the shorter check: 0.59 GB,
54 s (was 5.6 GB, 116 s); with IKNP: 4.7 GB, 54 s.
One silent instance alone: 12.6M OTs per direction in 1.4 s and 73 MB, of
which 68 MB is the one-time IKNP bootstrap of a run.

### Not changed
- Serialization formats. The silent pool is per run and never stored.
- Silent OT rests on LPN, which is not a standardized assumption; see README
  Security item 2 before enabling it.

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
