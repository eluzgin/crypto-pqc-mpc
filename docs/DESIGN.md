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
| F_Corr | `TrustedDealer` (see Security) |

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

## 6. Security

See README §Security for the full list. The main points:

* **Trusted dealer.** `TrustedDealer` stands in for F_Corr, so this build is
  *not* dealer-free. A dealer-free F_Corr (TinyOT from OT extension with PQ base
  OTs, and an edaBit protocol) is the main piece of missing work. Everything
  above the `CorrelatedRandomness` interface is unchanged by that swap.
* **Classical proof.** The paper's proof is for classical adversaries in the
  ROM. Choose λ = 256 for symmetric margin.
* **Channels and broadcast.** Authenticated, private pairwise channels are
  required. There is no broadcast, so security is with selective abort.
* **Constant time.** No constant-time guarantees.
