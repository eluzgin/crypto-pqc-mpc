# Design notes

This document maps the code onto the Triptych protocol (ePrint 2026/3084) and records
the implementation choices. Figure and section numbers refer to the paper.

## 1. Signature scheme

`mldsa.h/.cpp` is a from-scratch FIPS 204 implementation: NTT, ExpandA/S/Mask,
SampleInBall, Power2Round, Decompose, hints, encodings, and pure ML-DSA with
context strings. It is byte-identical to OpenSSL 3.6 for key generation from a
seed and for deterministic signing at all three levels (checked during
development; `scripts/openssl_interop.sh` checks threshold signatures under
`ctest`).

The threshold protocol signs with the **MPC-friendly variant** from Quorus
(Section 3.1). The commitment is `w = A y + e_w`, which adds a small error
`e_w ∈ S_η`. `w1` and `c` are computed in the clear. The secrets `(s, e)` are
sampled directly instead of from a seed. Public keys and signatures stay standard
FIPS 204, and correctness is exact: if `‖w0 − c e‖∞ < γ2 − β`, the verifier
recovers `w1`.

## 2. MPC substrate

| Paper | Code |
|---|---|
| BDOZ MACs over F_q, F_p (θ keys, ≥ 40-bit statistical security) | `ArithShares`, `theta_for_modulus` |
| TinyOT MACs over F_2, Δ_j = free-XOR offset | `BoolShares`, `Block` (λ = 128 or 256) |
| Open (one round, MAC-checked) | `put_open` / `take_open`: the share plus SHA3-256 of the MACs; the receiver recomputes from its keys |
| F_Backend RandBit, edaBit | `CorrelatedRandomness::random_bits`, `edabits` |
| edaBit≤2η (rejection sampling, only validity bits opened) | `bounded_edabits` |
| BoolEval (GMW, one opening per AND layer) | `gmw_eval`: SIMD over coefficients, public wires local, wires freed after last use |
| Garble / SharedInput / PublicInput (Fig. 5, WRK) | `garble_offline`, `garbler_public_labels`, `garbled_evaluate` |
| F_Corr | `pre::PreprocessedRandomness` for bits and triples (§6); `TrustedDealer` for edaBits |

### Authenticated garbling

Party 0 evaluates and parties 1…n−1 garble (the paper's P_1 and P_2…P_n). For every
AND gate (α, β, γ), the parties hold authenticated masks λ_α, λ_β, λ_γ and
λ_σ = λ_α λ_β, the latter from one batched Beaver opening. They locally derive
shares of r_uv = (λ_α ⊕ u)(λ_β ⊕ v) ⊕ λ_γ. Garbler j encrypts each row under
H(sid, j, gate, row, L^j_{α,u}, L^j_{β,v}). The row holds its share r^j_uv, its MACs
M_k[r^j_uv] for all k ≠ j, and X^j = L^j_{γ,0} ⊕ r^j Δ_j ⊕ ⊕_{k≠j} K_j[r^k]. The
evaluator checks M_0[r^j] against its own key, then rebuilds every garbler's
output label from X^j and the MACs found in the other rows. Offline this takes
two rounds:

1. Beaver openings for the mask products, plus opening the masks of the public
   inputs and of the output wire, plus `d_w = x_w ⊕ λ_w` for the shared inputs.
2. Every garbler sends its tables and shared-input labels to party 0.

## 3. Circuits (Figure 9, Appendix 7)

`tmldsa_circuits.cpp` builds circuits with a constant-folding `Builder`.

* **C_pre (low-bit coefficient):** `w = (R_w + δ_w) mod q`. It then computes
  `x1' = ⌊(w + γ2 − 1)/(2γ2)⌋` by restoring division, `f = [x1' = m]`,
  `w1 = (1 − f) x1'` and `u_w = γ2 − w0 = (2γ2 − 1 − rem) + f`, which is
  Figure 14 without the intermediate `w0`. Finally it computes `M` and `K` from
  `u`.
* **C_pre (response coefficient):** `u_z = R_y`, then `M` and `K`.
* **M, K (Equation 3, Lemma 1):** case flags `f1 = [u ≥ 2γ − 2β]` and
  `f3 = ¬[u ≥ 2β + 1]`; `thr = (f1 ⊕ f3)(−u + f3(2β + 1)) mod 2^b`, using
  `2γ ≡ 0 mod 2^b`; `M = (R_S − thr) mod p`; `K = B ⊕ LSB(thr) ⊕ dir ⊕ LSB(M)`.
* **C_post:** `r_i = ε_i ⊕ K_i ⊕ LSB(δ_i) ⊕ [M_i < δ_i]` with a b-AND borrow
  chain, then an AND tree over all coefficients. It has exactly
  (ℓ+k)N(b+1) − 1 AND gates, matching the paper.

Tests:

* `cpre_w_decompose_exhaustive` checks the Decompose core against
  `mldsa::decompose` for **every** w ∈ [0, q), with random masking.
* `shift_compare_lemma1` checks the M/K circuit together with the C_post
  predicate against `2β < u + v < 2γ` for every v ∈ [0, 2β]. It covers
  boundary-heavy and random u, at all levels and for both bounds.

## 4. Protocols (Figures 7 and 8)

`run_keygen` (Fig. 7, top) runs these steps:

1. Agree on a session id.
2. Draw bounded edaBits R_s and R_e, and edaBits T_s and T_e mod p.
3. Compute and open `V = (R − T) mod p` in GMW, then set `[s]_p = η − V − [T]_p`.
4. Open a random ρ, set `[s]_q = η − [R_s]_q`, and open `t = A s + e`.

Each key share stores `[s]_q`, `[e]_q`, `[s]_p`, `[e]_p` and the parity bits
`LSB(R_s)` and `LSB(R_e)`, which are the parities of s and e because η is even.

`run_presign` (Fig. 7, bottom; Phases 1–2):

1. Draw the edaBits R_y, R_ew (bounded), R_w and R_S, and the random bits B.
2. Compute `[w] = A[y] + [e_w]` and open `δ_w = w − R_w`.
3. Evaluate C_pre in GMW, with low-bit and response coefficients in two SIMD
   passes.
4. Garble C_post, with (M, K) as offline shared inputs.

`run_sign_online` (Fig. 8; Phase 3) has four rounds:

| Round | Direction | Content |
|---|---|---|
| R1 | all ↔ all | open `w1`, plus a digest binding μ (aborts if the parties sign different messages); compute c̃ and c |
| R2 | all ↔ all | open `δ_H = R_S − (β − cs, β + ce) mod p` and `ε = B ⊕ LSB(β) ⊕ c̄·(LSB s, LSB e)`; the F_2 product is a cyclic convolution |
| R3 | garblers → P0 | labels for (δ_H, ε), plus each garbler's share of `z = y + cs` and a digest of its MACs, encrypted under H(sid, j, R^{1⊕π_o}_{j,o}); P0 evaluates C_post and, if r = 1, decrypts, checks the MACs and sums z |
| R4 | P0 → garblers | `R^{r⊕π_o}_{j,o}` (authenticates r) and z; garblers check the string and Equation (4) |

After R4 everyone computes the hint locally. The signature is emitted only if
`‖c t0‖∞ < γ2`, `HW(h) ≤ ω` and FIPS 204 verification passes. Otherwise the
attempt is rejected. P0 aborts if z fails Equation (4) (Lemma 2 / MSIS).

Measured on ML-DSA-44 with n = 2, one attempt sends about 3 MB offline and
0.32 MB online in total. The paper reports 0.15 MB per party online at n = 2.

## 5. Message engine

Protocols are C++20 coroutines (`Task<T>`) awaiting `Protocol::exchange(out,
expect)`. Each call is one round. All parties perform the same sequence of
calls, and messages carry the round index, so out-of-order delivery is buffered.
`start()` and `step()` give the same caller-driven model as Unbound's
`MPCCrypto_step`, but for n parties. Contexts in the middle of a protocol cannot
be serialized: coroutine frames are opaque. Key shares and messages can.

## 6. Dealer-free preprocessing (F_Corr without a dealer)

The parties generate random bits and AND triples themselves. This is secure
against n−1 malicious parties and post-quantum throughout. `ot.h` and
`preprocess.h` implement it in four layers.

1. **ML-KEM (FIPS 203).** `mlkem.cpp` is byte-identical to OpenSSL 3.6 for
   key generation from a seed, and the two interoperate for encapsulation and
   decapsulation at all three levels. `ctest` runs this as
   `openssl_mlkem_interop`.
2. **Base OT (Masny-Rindal style over ML-KEM).** The receiver, with choice
   bit b, generates an ML-KEM key (t_hat_b, rho) and a uniform r_{1-b}. It
   sends r_b = t_hat_b − H(r_{1-b}) and r_{1-b}. The sender rebuilds both keys
   as r_c + H(r_{1-c}) and encapsulates to each. H maps into the public-key
   space and is bound to (sid, receiver, sender, column). Party j's choice
   string in its λ base OTs with every peer is its global key Δ_j. There are
   ML-KEM-768 OTs for λ = 128 and ML-KEM-1024 for λ = 256. This happens once
   per party set (3 rounds), and the result persists as `OtSetup`.
3. **Correlated OT extension (IKNP with the KOS15 check).** The receiver
   expands both seeds of each column with SHAKE128 and sends
   u = G(k0) ⊕ G(k1) ⊕ x. The sender gets q = t ⊕ x·Δ_j after transposing,
   which is exactly the TinyOT MAC relation M = K ⊕ x·Δ. κ + 40 padding rows,
   with choices independent for each peer, hide x in the KOS check. The sender
   then verifies Σχ_i q_i = Σχ_i t_i ⊕ (Σχ_i x_i)·Δ over GF(2^λ). This takes
   3 rounds per extension, with all peers in parallel. A per-pair counter keeps
   PRG streams fresh across calls.
4. **TinyOT (WRK17).**
   * *aBits:* every party authenticates the same random bits toward all peers.
     40 coin-tossed linear combinations, each masked by one extra bit, are
     opened with MAC checks. The opened values are echoed, which catches a
     party that used different bits with different peers.
   * *Leaky AND:* for each pair, one correlation-robust hash call per MAC key
     yields both the half-AND bit (shares of x_j·y_i) and the check
     half-AND (shares of x_j·Φ_i, where Φ_i is a share of y·Δ). Parties
     publish d = z ⊕ r and echo it. They then check ⊕_i H_i = (xy ⊕ z)·Δ = 0.
     The check is compressed to one GF(2^λ) element per party with coin-tossed
     coefficients chosen after all messages are fixed, then committed before
     it is opened. A cheater learns a bit of x with probability 1/2 of being
     caught.
     Only the low `kLeakyCheckBits` (= ρ = 40) bits of Φ_i and of the hash
     take part, so the check message is 5 bytes per leaky triple and peer,
     not a λ-bit block. The check then reads (xy ⊕ z)·π(Δ) = 0 for the
     truncation π: a wrong triple passes only if the cheater cancels π of
     the honest parties' Δ, one guess of 40 bits that is the same for every
     triple of the run, and a wrong guess aborts and retires the setup. This
     is a statistical 2^-40 bound like the bucketing; no key is shortened
     (the truncated hash still hides the other half, which needs all of Δ).
     The argument is this library's own and was not checked against the
     literature; set `kLeakyCheckBits` to 64 for a wider margin.
   * *Bucketing:* a coin-tossed permutation groups the leaky triples into
     buckets of B = ⌈1 + ρ/log2 L⌉ (3 for 2^20 triples, 4 for 2^16). Each bucket
     opens d = y_1 ⊕ y_m and combines (x_1 ⊕ x_m, y_1, z_1 ⊕ z_m ⊕ d·x_m).
     The bucket-size formula follows WRK's analysis and should be checked
     against the paper in review.
   * *Rounds:* coin tosses are chained: each party reveals its share of coin
     k together with a commitment to its share of coin k+1, so a coin costs
     one round (the first of a run costs one more, for the commitments).
     The leaky-AND check and the bucket permutation come from one coin,
     revealed in the round that echoes d (every d is fixed by then), and the
     bucket differences d = y_1 ⊕ y_m are opened in the round that commits
     the check value. A chunk costs 9 rounds with silent OT (11 with IKNP),
     whatever its size: 4 for the aBits (OTs, coin, opening, echo) and 5 for
     the leaky AND and bucketing (half-AND, d, echo and coin, commitment and
     bucket opening, check opening). Opening the bucket differences before
     the check value is opened reveals only y differences, which are
     independent of the honest parties' x; the check verdict still comes
     before any triple is used.

`PreprocessProtocol` runs these steps in chunks (`kDefaultChunk` = 2^20
triples, so B = 3; lower `Request::chunk` to save memory) and
returns a `PreprocessedRandomness` store. The store serves requests in the
order the protocols make them, serializes, and forwards edaBit requests to a
fallback provider. It keeps material in the chunks it was added in (moved
in, not copied) and frees a chunk once it is used up, so it holds only what
is still unused; the saved format is unchanged (the remaining elements,
concatenated).

*Memory.* Boolean shares store one MAC row and one key row per other party
(n − 1 rows, not n). A triple chunk's working set is bounded by
`Request::chunk`; the largest remaining item is the set of triples the
edaBit conversions consume in one shared evaluation (about 12 million at
n = 2 for ML-DSA-44, roughly 1.2 GB per party), which keeps them to one set
of GMW rounds. Tests cover:

* COT relations for every pair, including after setup serialization.
* KOS rejecting a receiver with corrupted seeds.
* Triples opened and checked for c = a·b, for n = 2 and 3.
* Fault injection: flipped half-AND bits are caught by the triple check.
* GMW and authenticated garbling on dealer-free material.
* A full ML-DSA-44 threshold signature whose bits and triples are all
  dealer-free.

### 6.1 edaBits

An edaBit is a random r held both as a BDOZ sharing mod m (m = q or the small
prime p) and as TinyOT-authenticated bits. Triptych consumes four kinds:
full-range values mod q (masks for w) and mod p, and small-range values
(fewer bits than m, e.g. the mask for y and the candidates that
`bounded_edabits` filters). `make_edabits` produces them in four steps.

5. **Arithmetic MACs (COPE, MASCOT orientation).** `SetupProtocol` adds
   θ·⌈log₂ m⌉ base OTs per pair and modulus in which the key holder's choice
   bits are the bits of its α_t. To authenticate inputs, the provider sends
   u = G(k0) − G(k1) + x mod m per column; the key holder gets
   G(k_bit) + bit·u = G(k0) + bit·x. Summing columns with weights 2^c gives
   M = K + α_t·x (`ot::auth_inputs`, 1 round). A provider that uses different
   x in different columns only learns α bits by causing aborts (the MASCOT
   selective-failure argument); the MACs stay binding.
6. **Conversion (Boolean → Z_m).** r is a sum of XOR-shared random aBits. Each
   party j picks a private mask s_j of nb + 40 bits, authenticated both as
   aBits (its own bits, no one else's) and mod m by COPE. GMW evaluates
   v = r + Σ_j s_j over the integers and opens it; then
   ⟨r⟩_m = (v mod m) − Σ_j ⟨s_j⟩_m. The 40 extra bits make v statistically
   hide r. A party whose two encodings of s_j disagree shifts the arithmetic
   side by an error ε of its own choosing, fixed before any later coin toss.
   Cost: about n·(nb + 40) ANDs per value.
7. **Verification.**
   * *Full range:* r < m by rejection (GMW comparison; only the accept bit is
     opened). N verified checkers come from B·N candidates (B = bucket size):
     after a coin-tossed permutation each bucket's first element is checked
     against each of the others by opening (g₁ + g_k) mod m in both domains
     (a Boolean modular adder; the arithmetic sum). g_k is then discarded,
     so the opened value hides g₁. A bucket passes only if all its errors
     cancel pairwise, which needs every element of the bucket corrupted; with
     B = ⌈1 + ρ/log₂N⌉ that happens with probability about 2^−ρ.
   * *Small range* (2^nb < m): each value is checked once against a fresh
     verified checker in the same way, so its error must be zero.
   Full-range requests are served by verified checkers directly.
8. **Rounds.** All moduli and kinds advance together through four phases,
   each one shared GMW evaluation (`gmw_eval_multi`: equal-depth AND layers
   of all circuits open in one round) followed by one opening round: (A)
   the range test of the candidates, (B) every conversion, (C) the bucket
   checks of the checkers, (D) the checks of small-range values against
   verified checkers. C stays before D, so a small-range value is only
   combined with checkers that passed their own check. All random bits of a
   run come from one aBit call, and COPE runs once per modulus. One presign
   preprocessing run (ML-DSA-44) takes about 300 rounds, of which about 140
   are GMW depth (22 + 64 + 25 + 25) and most of the rest triple chunks.

`Request` lists the bits, triples and edaBit kinds to produce;
`UsageRecorder` measures a protocol's consumption in a dry run (against a
dealer, counts only) and scales it by a margin, since `bounded_edabits`
rejection is random. The triples consumed internally by the edaBit circuits
are generated before each phase, in chunks of up to `Request::chunk`;
leftovers carry over to the next phase.

Tests: COPE relations under MAC-checked openings (n = 3, both moduli); edaBit
values, bits and ranges for n = 2 and 3; inconsistent masks caught on both
the checker path and the small-range path; and a full ML-DSA-44 threshold
key generation and signature with no dealer at all.

**Cost (n = 2, one machine, ML-DSA-44):**
* Triples: about 520 bytes of traffic each.
* edaBits: in a 360-value test batch about 0.75 MB each, mostly the triples
  consumed by rejection, conversion and bucketed checks (B = 5–7 at these
  batch sizes).
* One presign attempt (91.8k bits, 731k triples and about 9.9k edaBits, with a
  1.6× margin): 2.2–2.6 min and 6.0 GB. Key generation: 2.2 min, 5.6 GB.
  The fully dealer-free test (`--heavy`) signed on its second attempt in 7 min.

Larger batches and a hand-tuned C_pre are the natural next optimizations.
The numbers above predate the shortened leaky-AND check and the threading;
see the README and CHANGELOG for current figures.

### 6.2 Silent OT (opt-in, `silent_ot.h`)

Every authenticated bit is one correlated OT with each peer. The IKNP
extension sends λ bits per OT; with three bits per leaky triple that was
about three quarters of the triple traffic. `ot::cot_all` is the single
entry point: with `OtSetup::cot_mode == CotMode::Silent` it serves requests
from a per-run pool (`CotPool`, opened by `PoolScope`) of *random* correlated
OTs and turns each into the wanted choice bit by sending one bit
(derandomization). The pool is refilled by LPN instances in the style of
Ferret (Yang et al., CCS 2020), per ordered pair of parties:

1. *Noise.* The receiver picks one position α in each of t blocks of 2^b
   leaves. For each block the sender expands a GGM tree from a fresh seed
   (one Keccak-p[1600,12] call per node, salted with a run key and the tree
   number) and the receiver gets, through b OTs made from existing correlated
   OTs, the XOR of the left and of the right nodes of every level it is
   entitled to: all leaves but α. A correction block makes the two leaf
   vectors differ by Δ exactly at α.
2. *Check.* The receiver sends a fresh seed for coefficients χ and
   x' = x* + Σ χ_α, where x* packs the choice bits of λ further correlated
   OTs. Both sides compute Σ χ_i · leaf_i plus the packed OTs; the sender
   sends a digest of its value and the receiver compares. A sender whose
   trees are inconsistent passes only by guessing noise positions, which is
   the leakage Ferret's analysis allows, and here a failed check also
   retires the setup.
3. *Code.* Both sides apply the same public 10-local linear code (indices
   from TurboSHAKE128 under the run key) to k old correlated OTs and add
   the sparse vectors. Under LPN with regular noise the n results are
   pseudorandom correlated OTs.

An instance consumes k + t·b + λ OTs and yields n. The first instance of a
run is paid for by one IKNP call with choice bits that are independent for
every peer (`cot_extend_random`; with shared bits, colluding peers could
compare derandomization bits and strip the noise). Later instances are paid
for by earlier output, and the pool always keeps enough for the next one.
Nothing of the pool is persisted: a run that ends drops what is left, so
there is no new state that could be replayed.

*Network shape.* Four rounds per refill and one per request, with small
messages: for the default parameters a refill sends about 0.9 MB per
direction and yields 14.6 million OTs. One instance runs per refill: an
instance holds 2^24 entries per peer and direction (about 0.55 GB with
λ = 128), so batching instances would save four rounds per extra instance
at that much more memory.

*Memory.* The pool keeps each instance's output as its own segment (no
copy into a growing array), hands entries out in order straight into the
requested shares, and frees a segment once it is used up.

*Parameters.* `LpnParams::standard()` is n = 2^24, k = 2^21, t = 2048
(blocks of 2^13), d = 10. These are larger than Ferret's published sets on
purpose; see §7.

## 7. Security

See README §Security for the full list. The main points:

* **Dealer-free.** Bits, triples and edaBits all come from the protocols in
  §6; `TrustedDealer` remains for tests and dry runs only.
* **Classical proof.** The paper's proof is for classical adversaries in the
  ROM. Choose λ = 256 for symmetric margin. The preprocessing protocols are
  standard (MASCOT, WRK17, Escudero et al.) but their composition here has
  not been independently reviewed.
* **Long-term MAC keys.** Δ and α live in `OtSetup` across runs and are
  baked into key shares. The KOS check, COPE and the base-OT ciphertexts
  each let a cheater learn about one key bit per attempt at the price of a
  detected abort. Within one run that is the standard trade-off; across
  retries it would add up, so any failure in setup or preprocessing sets
  `OtSetup::retired` (persisted, format v3) and every entry point then
  refuses the setup. Per-peer stream counters are advanced before the first
  message of each call, so a failed or abandoned run cannot replay a PRG
  stream with new secrets. Still open: the KOS15 proof gap, a consistency
  check for COPE inputs, and failures that only surface in a later protocol
  (a MAC-checked opening outside preprocessing does not retire the setup).
* **Silent OT adds LPN.** The default mode needs MLWE (ML-KEM base OTs)
  and hashing only. `CotMode::Silent` adds LPN with regular noise, which is
  believed post-quantum but is not standardized, and whose concrete
  security is still being revised downward: Kim et al. (arXiv 2610.29175)
  put Ferret's two parameter sets at about 2^98 and 2^110. Their attack
  costs roughly 2^(t·(k/n)/ln 2); the default set here gives 2^369 by that
  formula (Ferret's main set: 2^104), and the older ISD-type estimates only
  grow with t and k. No estimator was run and no quantum analysis exists
  for that attack, hence opt-in. The mode is not stored in the setup; all
  parties must configure it identically.
* **Hashes.** High-volume OT-layer hashing and PRGs use TurboSHAKE128
  (Keccak-p[1600,12], RFC 9861); everything else uses full SHA-3/SHAKE.
* **Channels and broadcast.** Authenticated, private pairwise channels are
  required. There is no broadcast, so security is with selective abort.
* **Constant time.** No constant-time guarantees.
