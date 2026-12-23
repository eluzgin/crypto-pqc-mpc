#include "pqc_mpc/random.h"

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
#include <stdlib.h>
#define PQMPC_HAVE_ARC4RANDOM 1
#elif defined(__linux__)
#include <sys/random.h>
#endif

namespace pqc_mpc {

void os_random(void* out, size_t len) {
#if defined(PQMPC_HAVE_ARC4RANDOM)
  arc4random_buf(out, len);
#elif defined(__linux__)
  auto* p = static_cast<uint8_t*>(out);
  while (len) {
    ssize_t r = getrandom(p, len, 0);
    if (r < 0) fail(ErrorCode::Crypto, "getrandom failed");
    p += r;
    len -= size_t(r);
  }
#else
#error "no OS randomness source for this platform"
#endif
}

Prg::Prg() {
  uint8_t seed[32];
  os_random(seed, sizeof(seed));
  sponge_.absorb_str("pqc_mpc/prg");
  sponge_.absorb(seed, sizeof(seed));
  std::memset(seed, 0, sizeof(seed));
}

Prg::Prg(const uint8_t seed[32]) {
  sponge_.absorb_str("pqc_mpc/prg");
  sponge_.absorb(seed, 32);
}

uint32_t Prg::uniform(uint32_t bound) {
  check(bound > 0, ErrorCode::BadArg, "uniform: bound must be positive");
  const uint64_t lim = UINT64_MAX - (UINT64_MAX % bound);
  for (;;) {
    uint64_t v = u64();
    if (v < lim) return uint32_t(v % bound);
  }
}

}  // namespace pqc_mpc
