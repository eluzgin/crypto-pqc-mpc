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
inline uint64_t rotl(uint64_t x, int s) { return (x << s) | (x >> (64 - s)); }
}  // namespace

void keccak_p1600(uint64_t s[25], int rounds) {
  for (int r = 24 - rounds; r < 24; ++r) {
    const uint64_t C0 = s[0] ^ s[5] ^ s[10] ^ s[15] ^ s[20];
    const uint64_t C1 = s[1] ^ s[6] ^ s[11] ^ s[16] ^ s[21];
    const uint64_t C2 = s[2] ^ s[7] ^ s[12] ^ s[17] ^ s[22];
    const uint64_t C3 = s[3] ^ s[8] ^ s[13] ^ s[18] ^ s[23];
    const uint64_t C4 = s[4] ^ s[9] ^ s[14] ^ s[19] ^ s[24];
    const uint64_t D0 = C4 ^ rotl(C1, 1);
    const uint64_t D1 = C0 ^ rotl(C2, 1);
    const uint64_t D2 = C1 ^ rotl(C3, 1);
    const uint64_t D3 = C2 ^ rotl(C4, 1);
    const uint64_t D4 = C3 ^ rotl(C0, 1);
    const uint64_t B0 = (s[0] ^ D0);
    const uint64_t B1 = rotl(s[6] ^ D1, 44);
    const uint64_t B2 = rotl(s[12] ^ D2, 43);
    const uint64_t B3 = rotl(s[18] ^ D3, 21);
    const uint64_t B4 = rotl(s[24] ^ D4, 14);
    const uint64_t B5 = rotl(s[3] ^ D3, 28);
    const uint64_t B6 = rotl(s[9] ^ D4, 20);
    const uint64_t B7 = rotl(s[10] ^ D0, 3);
    const uint64_t B8 = rotl(s[16] ^ D1, 45);
    const uint64_t B9 = rotl(s[22] ^ D2, 61);
    const uint64_t B10 = rotl(s[1] ^ D1, 1);
    const uint64_t B11 = rotl(s[7] ^ D2, 6);
    const uint64_t B12 = rotl(s[13] ^ D3, 25);
    const uint64_t B13 = rotl(s[19] ^ D4, 8);
    const uint64_t B14 = rotl(s[20] ^ D0, 18);
    const uint64_t B15 = rotl(s[4] ^ D4, 27);
    const uint64_t B16 = rotl(s[5] ^ D0, 36);
    const uint64_t B17 = rotl(s[11] ^ D1, 10);
    const uint64_t B18 = rotl(s[17] ^ D2, 15);
    const uint64_t B19 = rotl(s[23] ^ D3, 56);
    const uint64_t B20 = rotl(s[2] ^ D2, 62);
    const uint64_t B21 = rotl(s[8] ^ D3, 55);
    const uint64_t B22 = rotl(s[14] ^ D4, 39);
    const uint64_t B23 = rotl(s[15] ^ D0, 41);
    const uint64_t B24 = rotl(s[21] ^ D1, 2);
    s[0] = B0 ^ (~B1 & B2);
    s[1] = B1 ^ (~B2 & B3);
    s[2] = B2 ^ (~B3 & B4);
    s[3] = B3 ^ (~B4 & B0);
    s[4] = B4 ^ (~B0 & B1);
    s[5] = B5 ^ (~B6 & B7);
    s[6] = B6 ^ (~B7 & B8);
    s[7] = B7 ^ (~B8 & B9);
    s[8] = B8 ^ (~B9 & B5);
    s[9] = B9 ^ (~B5 & B6);
    s[10] = B10 ^ (~B11 & B12);
    s[11] = B11 ^ (~B12 & B13);
    s[12] = B12 ^ (~B13 & B14);
    s[13] = B13 ^ (~B14 & B10);
    s[14] = B14 ^ (~B10 & B11);
    s[15] = B15 ^ (~B16 & B17);
    s[16] = B16 ^ (~B17 & B18);
    s[17] = B17 ^ (~B18 & B19);
    s[18] = B18 ^ (~B19 & B15);
    s[19] = B19 ^ (~B15 & B16);
    s[20] = B20 ^ (~B21 & B22);
    s[21] = B21 ^ (~B22 & B23);
    s[22] = B22 ^ (~B23 & B24);
    s[23] = B23 ^ (~B24 & B20);
    s[24] = B24 ^ (~B20 & B21);
    s[0] ^= kRC[r];
  }
}

void keccak_f1600(uint64_t st[25]) { keccak_p1600(st, 24); }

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
      keccak_p1600(st_, rounds_);
      p += rate_;
      len -= rate_;
      continue;
    }
    st_[pos_ / 8] ^= uint64_t(*p) << (8 * (pos_ % 8));
    ++p;
    --len;
    if (++pos_ == rate_) {
      keccak_p1600(st_, rounds_);
      pos_ = 0;
    }
  }
  return *this;
}

void Keccak::finalize() {
  st_[pos_ / 8] ^= uint64_t(dom_) << (8 * (pos_ % 8));
  st_[(rate_ - 1) / 8] ^= 0x80ULL << (8 * ((rate_ - 1) % 8));
  keccak_p1600(st_, rounds_);
  pos_ = 0;
  squeezing_ = true;
}

void Keccak::squeeze(void* out, size_t len) {
  if (!squeezing_) finalize();
  auto* o = static_cast<uint8_t*>(out);
  while (len) {
    if (pos_ == rate_) {
      keccak_p1600(st_, rounds_);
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
