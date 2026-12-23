// Keccak-f[1600], SHA3 and SHAKE (FIPS 202).
#pragma once

#include "pqc_mpc/common.h"

namespace pqc_mpc {

void keccak_f1600(uint64_t st[25]);
// Keccak-p[1600, rounds]: the last `rounds` rounds of Keccak-f[1600].
void keccak_p1600(uint64_t st[25], int rounds);

// Incremental sponge. Absorb, then squeeze (absorbing after squeezing is an error).
class Keccak {
 public:
  Keccak(size_t rate_bytes, uint8_t domain, int rounds = 24) : rate_(rate_bytes), dom_(domain), rounds_(rounds) {
    reset();
  }
  void reset();
  Keccak& absorb(const void* data, size_t len);
  Keccak& absorb(const Bytes& b) { return absorb(b.data(), b.size()); }
  Keccak& absorb_u8(uint8_t v) { return absorb(&v, 1); }
  Keccak& absorb_u32(uint32_t v) { return absorb(&v, 4); }
  Keccak& absorb_str(const char* s) { return absorb(s, std::strlen(s)); }
  void squeeze(void* out, size_t len);
  Bytes squeeze(size_t len) {
    Bytes b(len);
    squeeze(b.data(), len);
    return b;
  }

 private:
  void finalize();
  uint64_t st_[25];
  size_t rate_;
  size_t pos_;
  uint8_t dom_;
  int rounds_;
  bool squeezing_;
};

struct Shake128 : Keccak {
  Shake128() : Keccak(168, 0x1F) {}
};
struct Shake256 : Keccak {
  Shake256() : Keccak(136, 0x1F) {}
};
// TurboSHAKE128 (RFC 9861): Keccak-p[1600, 12] sponge, rate 168, domain byte D.
// Used only for high-volume internal PRGs and hashing in the OT layer.
struct TurboShake128 : Keccak {
  explicit TurboShake128(uint8_t D = 0x1F) : Keccak(168, D, 12) {}
};
struct Sha3_256 : Keccak {
  Sha3_256() : Keccak(136, 0x06) {}
  Bytes digest() { return squeeze(32); }
};
struct Sha3_512 : Keccak {
  Sha3_512() : Keccak(72, 0x06) {}
  Bytes digest() { return squeeze(64); }
};

Bytes sha3_256(const void* data, size_t len);
inline Bytes sha3_256(const Bytes& b) { return sha3_256(b.data(), b.size()); }
Bytes shake256(const void* data, size_t len, size_t outlen);
inline Bytes shake256(const Bytes& b, size_t outlen) { return shake256(b.data(), b.size(), outlen); }

}  // namespace pqc_mpc
