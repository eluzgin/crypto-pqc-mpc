// Authenticated secret sharing.
//
//  * BoolShares: TinyOT / BDOZ-style authenticated XOR sharing of bits. Party i
//    holds a share x_i; for every j != i it holds M_j[x_i] and party j holds
//    K_j[x_i] with  M_j[x_i] = K_j[x_i] ^ x_i * Delta_j.  Delta_j is party j's
//    global key, which also serves as its free-XOR offset when garbling.
//  * ArithShares: BDOZ authenticated additive sharing over Z_m (m = q or p),
//    with theta independent MAC keys per pair so a forgery succeeds with
//    probability at most m^-theta (>= 40 bits of statistical security).
//
// Both are SIMD containers: one object holds `size` independent sharings.
// BoolShares store one mac/key row per other party (n - 1 rows); ArithShares
// store a row for all n parties, the owner's unused.
#pragma once

#include <cassert>
#include <utility>

#include "pqc_mpc/common.h"

#ifndef PQMPC_LAMBDA_BITS
#define PQMPC_LAMBDA_BITS 128
#endif

namespace pqc_mpc {

constexpr size_t kLambdaBits = PQMPC_LAMBDA_BITS;
static_assert(kLambdaBits == 128 || kLambdaBits == 256, "PQMPC_LAMBDA_BITS must be 128 or 256");
constexpr size_t kBlockWords = kLambdaBits / 64;
constexpr size_t kBlockBytes = kLambdaBits / 8;

struct Block {
  uint64_t w[kBlockWords] = {};
  Block& operator^=(const Block& o) {
    for (size_t i = 0; i < kBlockWords; ++i) w[i] ^= o.w[i];
    return *this;
  }
  friend Block operator^(Block a, const Block& b) { return a ^= b; }
  bool operator==(const Block& o) const {
    uint64_t d = 0;
    for (size_t i = 0; i < kBlockWords; ++i) d |= w[i] ^ o.w[i];
    return d == 0;
  }
  bool operator!=(const Block& o) const { return !(*this == o); }
};

inline Block masked(bool b, const Block& x) {
  Block r;
  const uint64_t m = 0 - uint64_t(b);
  for (size_t i = 0; i < kBlockWords; ++i) r.w[i] = x.w[i] & m;
  return r;
}

// Smallest theta with theta * log2(m) >= rho.
uint32_t theta_for_modulus(uint32_t modulus, uint32_t rho_bits = 40);

inline uint32_t add_mod(uint32_t a, uint32_t b, uint32_t m) {
  uint32_t r = a + b;
  return r >= m ? r - m : r;
}
inline uint32_t sub_mod(uint32_t a, uint32_t b, uint32_t m) { return a >= b ? a - b : a + m - b; }
inline uint32_t mul_mod(uint32_t a, uint32_t b, uint32_t m) { return uint32_t(uint64_t(a) * b % m); }

// A party's long-term MAC keys (bound to one correlated-randomness session).
struct GlobalKeys {
  Block delta;
  std::vector<std::pair<uint32_t, std::vector<uint32_t>>> alphas;  // modulus -> theta keys
  const std::vector<uint32_t>& alpha(uint32_t modulus) const;
  void serialize(Writer& w) const;
  static GlobalKeys deserialize(Reader& r);
};

class BoolShares {
 public:
  uint32_t n = 0, me = 0;
  size_t size = 0;
  std::vector<uint8_t> bit;  // my shares
  std::vector<Block> mac;    // row(j): M_j[x_me]  (j != me)
  std::vector<Block> key;    // row(j): K_me[x_j]  (j != me)

  BoolShares() = default;
  BoolShares(uint32_t n_, uint32_t me_, size_t size_)
      : n(n_), me(me_), size(size_), bit(size_, 0), mac(rows(n_) * size_), key(rows(n_) * size_) {}

  static size_t rows(uint32_t n_) { return n_ ? size_t(n_) - 1 : 0; }
  // Row of party j != me in mac and key.
  size_t row(uint32_t j) const {
    assert(j != me && j < n);
    return j < me ? j : j - 1;
  }
  Block& M(uint32_t j, size_t i) { return mac[row(j) * size + i]; }
  const Block& M(uint32_t j, size_t i) const { return mac[row(j) * size + i]; }
  Block& K(uint32_t j, size_t i) { return key[row(j) * size + i]; }
  const Block& K(uint32_t j, size_t i) const { return key[row(j) * size + i]; }
  const Block* mac_row(uint32_t j) const { return mac.data() + row(j) * size; }
  Block* key_row(uint32_t j) { return key.data() + row(j) * size; }
  Block* mac_row(uint32_t j) { return mac.data() + row(j) * size; }

  // Keeps the first `count` elements, in place (no reallocation).
  void truncate(size_t count);

  // Element operations.
  void set(size_t i, const BoolShares& src, size_t si);
  void xor_elem(size_t i, const BoolShares& src, size_t si);  // this[i] ^= src[si]
  void xor_const(size_t i, bool v, const Block& my_delta);    // this[i] ^= public v
  void and_const(size_t i, bool v);                           // this[i] &= public v

  // Whole-vector operations.
  BoolShares& operator^=(const BoolShares& o);
  void xor_public(const std::vector<uint8_t>& v, const Block& my_delta);
  void and_public(const std::vector<uint8_t>& v);
  BoolShares slice(size_t start, size_t count) const;
  BoolShares gather(const std::vector<size_t>& idx) const;
  void append(const BoolShares& o);
  static BoolShares concat(const std::vector<const BoolShares*>& parts);
  // Sharing of a public vector.
  static BoolShares from_public(uint32_t n, uint32_t me, const std::vector<uint8_t>& v, const Block& my_delta);

  void serialize(Writer& w) const;
  static BoolShares deserialize(Reader& r);
};

class ArithShares {
 public:
  uint32_t n = 0, me = 0, mod = 0, theta = 0;
  size_t size = 0;
  std::vector<uint32_t> val;  // my shares in [0, mod)
  std::vector<uint32_t> mac;  // [(j*theta + t)*size + i] = M_j[x_me]_t
  std::vector<uint32_t> key;  // [(j*theta + t)*size + i] = K_me[x_j]_t

  ArithShares() = default;
  ArithShares(uint32_t n_, uint32_t me_, uint32_t mod_, uint32_t theta_, size_t size_)
      : n(n_), me(me_), mod(mod_), theta(theta_), size(size_),
        val(size_, 0), mac(size_t(n_) * theta_ * size_, 0), key(size_t(n_) * theta_ * size_, 0) {}

  uint32_t* mac_row(uint32_t j, uint32_t t) { return mac.data() + (size_t(j) * theta + t) * size; }
  const uint32_t* mac_row(uint32_t j, uint32_t t) const { return mac.data() + (size_t(j) * theta + t) * size; }
  uint32_t* key_row(uint32_t j, uint32_t t) { return key.data() + (size_t(j) * theta + t) * size; }
  const uint32_t* key_row(uint32_t j, uint32_t t) const { return key.data() + (size_t(j) * theta + t) * size; }

  ArithShares& operator+=(const ArithShares& o);
  ArithShares& operator-=(const ArithShares& o);
  void negate();
  void add_public(const std::vector<uint32_t>& v, const std::vector<uint32_t>& my_alpha);
  void add_public_scalar(uint32_t c, const std::vector<uint32_t>& my_alpha);
  ArithShares slice(size_t start, size_t count) const;
  ArithShares gather(const std::vector<size_t>& idx) const;
  void append(const ArithShares& o);
  static ArithShares concat(const std::vector<const ArithShares*>& parts);

  // Applies a Z_mod-linear map f(in[size]) -> out[out_size] to the sharing
  // (shares, MACs and keys alike).
  template <class F>
  ArithShares map_linear(size_t out_size, F&& f) const {
    ArithShares r(n, me, mod, theta, out_size);
    f(val.data(), r.val.data());
    for (uint32_t j = 0; j < n; ++j) {
      if (j == me) continue;
      for (uint32_t t = 0; t < theta; ++t) {
        f(mac_row(j, t), r.mac_row(j, t));
        f(key_row(j, t), r.key_row(j, t));
      }
    }
    return r;
  }

  void serialize(Writer& w) const;
  static ArithShares deserialize(Reader& r);
};

}  // namespace pqc_mpc
