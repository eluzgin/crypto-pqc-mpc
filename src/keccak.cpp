#include "pqc_mpc/keccak.h"

namespace pqc_mpc {

namespace {
constexpr uint64_t kRC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
constexpr int kRot[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
constexpr int kPi[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};
inline uint64_t rotl(uint64_t x, int s) { return (x << s) | (x >> (64 - s)); }
}  // namespace

void keccak_f1600(uint64_t st[25]) {
  uint64_t bc[5];
  for (int r = 0; r < 24; ++r) {
    for (int i = 0; i < 5; ++i) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    for (int i = 0; i < 5; ++i) {
      uint64_t t = bc[(i + 4) % 5] ^ rotl(bc[(i + 1) % 5], 1);
      for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
    }
    uint64_t t = st[1];
    for (int i = 0; i < 24; ++i) {
      int j = kPi[i];
      uint64_t tmp = st[j];
      st[j] = rotl(t, kRot[i]);
      t = tmp;
    }
    for (int j = 0; j < 25; j += 5) {
      for (int i = 0; i < 5; ++i) bc[i] = st[j + i];
      for (int i = 0; i < 5; ++i) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
    }
    st[0] ^= kRC[r];
  }
}

void Keccak::reset() {
  std::memset(st_, 0, sizeof(st_));
  pos_ = 0;
  squeezing_ = false;
}

Keccak& Keccak::absorb(const void* data, size_t len) {
  check(!squeezing_, ErrorCode::State, "keccak: absorb after squeeze");
  auto* p = static_cast<const uint8_t*>(data);
  while (len) {
    if (pos_ == 0 && len >= rate_) {
      for (size_t i = 0; i < rate_ / 8; ++i) {
        uint64_t v;
        std::memcpy(&v, p + 8 * i, 8);
        st_[i] ^= v;
      }
      keccak_f1600(st_);
      p += rate_;
      len -= rate_;
      continue;
    }
    st_[pos_ / 8] ^= uint64_t(*p) << (8 * (pos_ % 8));
    ++p;
    --len;
    if (++pos_ == rate_) {
      keccak_f1600(st_);
      pos_ = 0;
    }
  }
  return *this;
}

void Keccak::finalize() {
  st_[pos_ / 8] ^= uint64_t(dom_) << (8 * (pos_ % 8));
  st_[(rate_ - 1) / 8] ^= 0x80ULL << (8 * ((rate_ - 1) % 8));
  keccak_f1600(st_);
  pos_ = 0;
  squeezing_ = true;
}

void Keccak::squeeze(void* out, size_t len) {
  if (!squeezing_) finalize();
  auto* o = static_cast<uint8_t*>(out);
  while (len) {
    if (pos_ == rate_) {
      keccak_f1600(st_);
      pos_ = 0;
    }
    if ((pos_ & 7) == 0 && len >= 8) {
      size_t lanes = std::min((rate_ - pos_) / 8, len / 8);
      std::memcpy(o, reinterpret_cast<const uint8_t*>(st_) + pos_, lanes * 8);
      o += lanes * 8;
      len -= lanes * 8;
      pos_ += lanes * 8;
      continue;
    }
    *o++ = uint8_t(st_[pos_ / 8] >> (8 * (pos_ % 8)));
    ++pos_;
    --len;
  }
}

Bytes sha3_256(const void* data, size_t len) {
  Sha3_256 h;
  h.absorb(data, len);
  return h.digest();
}

Bytes shake256(const void* data, size_t len, size_t outlen) {
  Shake256 h;
  h.absorb(data, len);
  return h.squeeze(outlen);
}

}  // namespace pqc_mpc
