// ML-KEM (FIPS 203): module-lattice key encapsulation.
//
// Used by the dealer-free preprocessing for post-quantum base OTs (ot.h).
// The internal (derandomized) entry points are exposed so they can be tested
// against other implementations, and so the OT can rebuild a public key from
// its NTT-domain vector t_hat.
#pragma once

#include <array>

#include "pqc_mpc/common.h"

namespace pqc_mpc::mlkem {

constexpr int N = 256;
constexpr int Q = 3329;

enum class Level { ML_KEM_512 = 512, ML_KEM_768 = 768, ML_KEM_1024 = 1024 };

struct Params {
  const char* name;
  int k, eta1, eta2, du, dv;
  size_t ek_bytes() const { return size_t(384) * k + 32; }
  size_t dk_bytes() const { return size_t(768) * k + 96; }
  size_t ct_bytes() const { return size_t(32) * (du * k + dv); }
};
const Params& params(Level level);

using Poly = std::array<int16_t, N>;  // coefficients in [0, q)
using PolyVec = std::vector<Poly>;

struct KeyPair {
  Bytes ek;  // encapsulation (public) key
  Bytes dk;  // decapsulation (secret) key
};

// ML-KEM.KeyGen_internal(d, z) and ML-KEM.KeyGen (fresh randomness).
KeyPair keygen_internal(Level level, const uint8_t d[32], const uint8_t z[32]);
KeyPair keygen(Level level);

// ML-KEM.Encaps_internal(ek, m) / Encaps. Returns the 32-byte shared key and
// writes the ciphertext. Throws ErrorCode::BadArg if ek fails the modulus check.
Bytes encaps_internal(Level level, const Bytes& ek, const uint8_t m[32], Bytes& ct);
Bytes encaps(Level level, const Bytes& ek, Bytes& ct);

// ML-KEM.Decaps (implicit rejection). Throws ErrorCode::BadArg on malformed input.
Bytes decaps(Level level, const Bytes& dk, const Bytes& ct);

// Encapsulation-key helpers: ek = ByteEncode_12(t_hat) || rho.
// decode_t returns false if some coefficient is >= q (non-canonical key).
bool decode_t(Level level, const uint8_t* ek, PolyVec& t_hat);
void encode_t(const PolyVec& t_hat, uint8_t* out);  // 384 * k bytes

}  // namespace pqc_mpc::mlkem
