// Randomness: OS entropy and a SHAKE-based PRG.
#pragma once

#include "pqc_mpc/keccak.h"

namespace pqc_mpc {

// Fills `out` with bytes from the operating system CSPRNG.
void os_random(void* out, size_t len);

// Deterministic PRG (SHAKE128 stream). Default constructor seeds from the OS.
class Prg {
 public:
  Prg();
  explicit Prg(const uint8_t seed[32]);
  void fill(void* out, size_t len) { sponge_.squeeze(out, len); }
  uint64_t u64() {
    uint64_t v;
    fill(&v, 8);
    return v;
  }
  bool bit() { return u64() & 1; }
  // Uniform integer in [0, bound), bound > 0.
  uint32_t uniform(uint32_t bound);

 private:
  Shake128 sponge_;
};

}  // namespace pqc_mpc
