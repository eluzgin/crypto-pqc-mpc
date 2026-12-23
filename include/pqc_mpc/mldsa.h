// ML-DSA (FIPS 204): parameters, ring arithmetic, encodings, and the
// single-party KeyGen / Sign / Verify algorithms. The threshold protocol
// produces signatures that verify under `verify()` unchanged.
#pragma once

#include <array>

#include "pqc_mpc/common.h"

namespace pqc_mpc::mldsa {

constexpr int32_t Q = 8380417;
constexpr int N = 256;
constexpr int D = 13;

enum class Level : uint8_t { ML_DSA_44 = 44, ML_DSA_65 = 65, ML_DSA_87 = 87 };

struct Params {
  Level level;
  const char* name;
  int k, l, eta, tau, beta;
  int32_t gamma1, gamma2;
  int omega;
  int lambda;  // collision strength in bits

  size_t ctilde_bytes() const { return size_t(lambda) / 4; }
  int gamma1_bits() const { return gamma1 == (1 << 17) ? 18 : 20; }  // 1 + bitlen(gamma1 - 1)
  int w1_bits() const { return gamma2 == (Q - 1) / 88 ? 6 : 4; }     // bitlen((q-1)/(2*gamma2) - 1)
  int eta_bits() const { return eta == 2 ? 3 : 4; }                   // bitlen(2*eta)
  size_t pk_bytes() const { return 32 + size_t(320) * k; }
  size_t sk_bytes() const { return 128 + size_t(32) * ((k + l) * eta_bits() + D * k); }
  size_t sig_bytes() const { return ctilde_bytes() + size_t(32) * l * gamma1_bits() + omega + k; }
};

const Params& params(Level level);
Level level_from_int(int v);  // 44, 65 or 87

using Poly = std::array<int32_t, N>;  // coefficients in [0, q)
using PolyVec = std::vector<Poly>;
using Matrix = std::vector<PolyVec>;  // k rows of l polynomials, NTT domain
using Challenge = std::array<int8_t, N>;  // coefficients in {-1, 0, 1}

// --- modular helpers --------------------------------------------------------
inline int32_t freeze(int64_t a) {
  a %= Q;
  return int32_t(a < 0 ? a + Q : a);
}
inline int32_t centered(int32_t a) { return a > (Q - 1) / 2 ? a - Q : a; }  // [0,q) -> centered
int32_t inf_norm(const Poly& p);
int32_t inf_norm(const PolyVec& v);

// --- NTT ---------------------------------------------------------------------
void ntt(Poly& a);
void intt(Poly& a);
Poly pointwise(const Poly& a, const Poly& b);
// NTT^{-1}(A_hat o NTT(v)) for v in normal domain.
PolyVec matvec(const Matrix& a_hat, const PolyVec& v);

// --- sampling ----------------------------------------------------------------
Matrix expand_a(const uint8_t rho[32], const Params& P);
Challenge sample_in_ball(const uint8_t* ctilde, size_t len, int tau);
Poly challenge_poly(const Challenge& c);  // as element of R_q

// --- rounding ----------------------------------------------------------------
void power2round(int32_t r, int32_t& r1, int32_t& r0);
void decompose(int32_t r, int32_t gamma2, int32_t& r1, int32_t& r0);
int32_t highbits(int32_t r, int32_t gamma2);
int32_t lowbits(int32_t r, int32_t gamma2);
bool make_hint(int32_t z, int32_t r, int32_t gamma2);
int32_t use_hint(bool h, int32_t r, int32_t gamma2);

// --- encodings ---------------------------------------------------------------
Bytes pk_encode(const uint8_t rho[32], const PolyVec& t1);
bool pk_decode(const Params& P, const Bytes& pk, uint8_t rho[32], PolyVec& t1);
Bytes w1_encode(const PolyVec& w1, const Params& P);
// z is given mod q (each coefficient centered value in [-gamma1+1, gamma1]).
Bytes sig_encode(const Params& P, const Bytes& ctilde, const PolyVec& z, const std::vector<std::vector<uint8_t>>& h);
bool sig_decode(const Params& P, const Bytes& sig, Bytes& ctilde, PolyVec& z, std::vector<std::vector<uint8_t>>& h);

// --- algorithms ----------------------------------------------------------------
struct KeyPair {
  Bytes pk, sk;
};

// ML-DSA.KeyGen_internal(xi) with a 32-byte seed.
KeyPair keygen_internal(Level level, const uint8_t xi[32]);
KeyPair keygen(Level level);  // random seed

// M' for "pure" ML-DSA: 0 || |ctx| || ctx || M.
Bytes format_message(const uint8_t* msg, size_t msg_len, const Bytes& ctx);
// mu = H(tr || M', 64)
Bytes compute_mu(const Bytes& tr, const Bytes& mprime);

Bytes sign_internal(Level level, const Bytes& sk, const Bytes& mprime, const uint8_t rnd[32]);
bool verify_internal(Level level, const Bytes& pk, const Bytes& mprime, const Bytes& sig);

// External (pure) ML-DSA interface. ctx must be at most 255 bytes.
Bytes sign(Level level, const Bytes& sk, const uint8_t* msg, size_t len, const Bytes& ctx = {},
           bool deterministic = false);
bool verify(Level level, const Bytes& pk, const uint8_t* msg, size_t len, const Bytes& sig, const Bytes& ctx = {});

}  // namespace pqc_mpc::mldsa
