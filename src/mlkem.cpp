// ML-KEM (FIPS 203). Straightforward reference implementation; arithmetic on
// int32 with explicit reductions (not constant-time hardened beyond avoiding
// secret-dependent branches in the arithmetic).
#include "pqc_mpc/mlkem.h"

#include "pqc_mpc/keccak.h"
#include "pqc_mpc/random.h"

namespace pqc_mpc::mlkem {

namespace {

const Params kParams[3] = {
    {"ML-KEM-512", 2, 3, 2, 10, 4},
    {"ML-KEM-768", 3, 2, 2, 10, 4},
    {"ML-KEM-1024", 4, 2, 2, 11, 5},
};

inline int16_t modq(int32_t x) {
  int32_t r = x % Q;
  return int16_t(r < 0 ? r + Q : r);
}

int32_t powmod(int32_t b, int32_t e) {
  int64_t r = 1, x = b;
  while (e) {
    if (e & 1) r = r * x % Q;
    x = x * x % Q;
    e >>= 1;
  }
  return int32_t(r);
}

int bitrev7(int i) {
  int r = 0;
  for (int b = 0; b < 7; ++b) r |= ((i >> b) & 1) << (6 - b);
  return r;
}

struct Tables {
  int16_t zetas[128];
  int16_t gammas[128];
  Tables() {
    for (int i = 0; i < 128; ++i) {
      zetas[i] = int16_t(powmod(17, bitrev7(i)));
      gammas[i] = int16_t(powmod(17, 2 * bitrev7(i) + 1));
    }
  }
};
const Tables& tables() {
  static const Tables t;
  return t;
}

void ntt(Poly& f) {
  const auto& T = tables();
  int i = 1;
  for (int len = 128; len >= 2; len >>= 1) {
    for (int start = 0; start < N; start += 2 * len) {
      const int32_t z = T.zetas[i++];
      for (int j = start; j < start + len; ++j) {
        const int32_t t = z * f[j + len] % Q;
        f[j + len] = modq(f[j] - t);
        f[j] = modq(f[j] + t);
      }
    }
  }
}

void intt(Poly& f) {
  const auto& T = tables();
  int i = 127;
  for (int len = 2; len <= 128; len <<= 1) {
    for (int start = 0; start < N; start += 2 * len) {
      const int32_t z = T.zetas[i--];
      for (int j = start; j < start + len; ++j) {
        const int32_t t = f[j];
        f[j] = modq(t + f[j + len]);
        f[j + len] = modq(z * (f[j + len] - t) % Q);
      }
    }
  }
  for (auto& c : f) c = modq(int32_t(c) * 3303 % Q);
}

// h += f * g in the NTT domain.
void mul_acc(Poly& h, const Poly& f, const Poly& g) {
  const auto& T = tables();
  for (int i = 0; i < 128; ++i) {
    const int32_t a0 = f[2 * i], a1 = f[2 * i + 1], b0 = g[2 * i], b1 = g[2 * i + 1];
    const int32_t c0 = (a0 * b0 + (a1 * b1 % Q) * T.gammas[i]) % Q;
    const int32_t c1 = (a0 * b1 + a1 * b0) % Q;
    h[2 * i] = modq(h[2 * i] + c0);
    h[2 * i + 1] = modq(h[2 * i + 1] + c1);
  }
}

void add_to(Poly& a, const Poly& b) {
  for (int i = 0; i < N; ++i) a[i] = modq(a[i] + b[i]);
}

// SampleNTT(rho || j || i).
Poly sample_ntt(const uint8_t rho[32], uint8_t j, uint8_t i) {
  Shake128 xof;
  xof.absorb(rho, 32).absorb_u8(j).absorb_u8(i);
  Poly a{};
  int n = 0;
  uint8_t buf[168];
  while (n < N) {
    xof.squeeze(buf, sizeof(buf));
    for (size_t p = 0; p + 3 <= sizeof(buf) && n < N; p += 3) {
      const int d1 = buf[p] | ((buf[p + 1] & 0x0F) << 8);
      const int d2 = (buf[p + 1] >> 4) | (buf[p + 2] << 4);
      if (d1 < Q) a[n++] = int16_t(d1);
      if (d2 < Q && n < N) a[n++] = int16_t(d2);
    }
  }
  return a;
}

Poly cbd(int eta, const uint8_t* buf) {
  Poly f{};
  for (int i = 0; i < N; ++i) {
    int x = 0, y = 0;
    for (int b = 0; b < eta; ++b) {
      const int p = 2 * i * eta + b, q = 2 * i * eta + eta + b;
      x += (buf[p >> 3] >> (p & 7)) & 1;
      y += (buf[q >> 3] >> (q & 7)) & 1;
    }
    f[i] = modq(x - y);
  }
  return f;
}

Poly prf_cbd(int eta, const uint8_t s[32], uint8_t b) {
  uint8_t buf[64 * 3];
  Shake256 h;
  h.absorb(s, 32).absorb_u8(b);
  h.squeeze(buf, size_t(64) * eta);
  return cbd(eta, buf);
}

void byte_encode(const Poly& f, int d, uint8_t* out) {
  std::memset(out, 0, size_t(32) * d);
  size_t bit = 0;
  for (int i = 0; i < N; ++i) {
    const uint32_t v = uint32_t(f[i]);
    for (int b = 0; b < d; ++b, ++bit) out[bit >> 3] |= uint8_t(((v >> b) & 1) << (bit & 7));
  }
}

// ByteDecode_d; for d = 12 the values are returned unreduced (caller checks < q).
Poly byte_decode(const uint8_t* in, int d) {
  Poly f{};
  size_t bit = 0;
  for (int i = 0; i < N; ++i) {
    uint32_t v = 0;
    for (int b = 0; b < d; ++b, ++bit) v |= uint32_t((in[bit >> 3] >> (bit & 7)) & 1) << b;
    f[i] = int16_t(v);
  }
  return f;
}

inline int16_t compress(int16_t x, int d) {
  return int16_t(((uint32_t(x) << d) + Q / 2) / Q & ((1u << d) - 1));
}
inline int16_t decompress(int16_t y, int d) { return int16_t((uint32_t(y) * Q + (1u << (d - 1))) >> d); }

struct Pke {
  const Params& P;
  explicit Pke(const Params& p) : P(p) {}

  std::vector<PolyVec> expand(const uint8_t rho[32]) const {
    std::vector<PolyVec> A(P.k, PolyVec(P.k));
    for (int i = 0; i < P.k; ++i)
      for (int j = 0; j < P.k; ++j) A[i][j] = sample_ntt(rho, uint8_t(j), uint8_t(i));
    return A;
  }

  void keygen(const uint8_t d[32], Bytes& ek, Bytes& dk) const {
    uint8_t in[33], g[64];
    std::memcpy(in, d, 32);
    in[32] = uint8_t(P.k);
    Sha3_512 G;
    G.absorb(in, 33);
    G.squeeze(g, 64);
    const uint8_t* rho = g;
    const uint8_t* sigma = g + 32;
    auto A = expand(rho);
    uint8_t nonce = 0;
    PolyVec s(P.k), e(P.k), t(P.k);
    for (auto& p : s) p = prf_cbd(P.eta1, sigma, nonce++);
    for (auto& p : e) p = prf_cbd(P.eta1, sigma, nonce++);
    for (auto& p : s) ntt(p);
    for (auto& p : e) ntt(p);
    for (int i = 0; i < P.k; ++i) {
      t[i] = e[i];
      for (int j = 0; j < P.k; ++j) mul_acc(t[i], A[i][j], s[j]);
    }
    ek.assign(P.ek_bytes(), 0);
    encode_t(t, ek.data());
    std::memcpy(ek.data() + 384 * P.k, rho, 32);
    dk.assign(size_t(384) * P.k, 0);
    encode_t(s, dk.data());
  }

  Bytes encrypt(const PolyVec& t, const uint8_t rho[32], const uint8_t m[32], const uint8_t r[32]) const {
    auto A = expand(rho);
    uint8_t nonce = 0;
    PolyVec y(P.k), e1(P.k);
    for (auto& p : y) p = prf_cbd(P.eta1, r, nonce++);
    for (auto& p : e1) p = prf_cbd(P.eta2, r, nonce++);
    Poly e2 = prf_cbd(P.eta2, r, nonce);
    for (auto& p : y) ntt(p);
    Bytes ct(P.ct_bytes());
    for (int i = 0; i < P.k; ++i) {
      Poly u{};
      for (int j = 0; j < P.k; ++j) mul_acc(u, A[j][i], y[j]);
      intt(u);
      add_to(u, e1[i]);
      for (auto& c : u) c = compress(c, P.du);
      byte_encode(u, P.du, ct.data() + size_t(32) * P.du * i);
    }
    Poly v{};
    for (int j = 0; j < P.k; ++j) mul_acc(v, t[j], y[j]);
    intt(v);
    add_to(v, e2);
    for (int i = 0; i < N; ++i) {
      const int16_t mu = decompress(int16_t((m[i >> 3] >> (i & 7)) & 1), 1);
      v[i] = compress(modq(v[i] + mu), P.dv);
    }
    byte_encode(v, P.dv, ct.data() + size_t(32) * P.du * P.k);
    return ct;
  }

  void decrypt(const uint8_t* dk_pke, const Bytes& ct, uint8_t m[32]) const {
    Poly w = byte_decode(ct.data() + size_t(32) * P.du * P.k, P.dv);
    for (auto& c : w) c = decompress(c, P.dv);
    Poly acc{};
    for (int i = 0; i < P.k; ++i) {
      Poly u = byte_decode(ct.data() + size_t(32) * P.du * i, P.du);
      for (auto& c : u) c = decompress(c, P.du);
      ntt(u);
      Poly s = byte_decode(dk_pke + 384 * i, 12);
      for (auto& c : s) c = modq(c);
      mul_acc(acc, s, u);
    }
    intt(acc);
    std::memset(m, 0, 32);
    for (int i = 0; i < N; ++i) {
      const int16_t c = compress(modq(w[i] - acc[i]), 1);
      m[i >> 3] |= uint8_t(c << (i & 7));
    }
  }
};

Bytes h256(const uint8_t* p, size_t n) { return sha3_256(p, n); }

}  // namespace

const Params& params(Level level) {
  switch (level) {
    case Level::ML_KEM_512: return kParams[0];
    case Level::ML_KEM_768: return kParams[1];
    case Level::ML_KEM_1024: return kParams[2];
  }
  fail(ErrorCode::BadArg, "mlkem: bad level");
}

bool decode_t(Level level, const uint8_t* ek, PolyVec& t) {
  const auto& P = params(level);
  t.assign(P.k, Poly{});
  bool ok = true;
  for (int i = 0; i < P.k; ++i) {
    t[i] = byte_decode(ek + 384 * i, 12);
    for (auto& c : t[i]) {
      ok &= c < Q;
      c = modq(c);
    }
  }
  return ok;
}

void encode_t(const PolyVec& t, uint8_t* out) {
  for (size_t i = 0; i < t.size(); ++i) byte_encode(t[i], 12, out + 384 * i);
}

KeyPair keygen_internal(Level level, const uint8_t d[32], const uint8_t z[32]) {
  const auto& P = params(level);
  KeyPair kp;
  Bytes dk_pke;
  Pke(P).keygen(d, kp.ek, dk_pke);
  kp.dk = dk_pke;
  kp.dk.insert(kp.dk.end(), kp.ek.begin(), kp.ek.end());
  Bytes h = h256(kp.ek.data(), kp.ek.size());
  kp.dk.insert(kp.dk.end(), h.begin(), h.end());
  kp.dk.insert(kp.dk.end(), z, z + 32);
  return kp;
}

KeyPair keygen(Level level) {
  uint8_t dz[64];
  os_random(dz, 64);
  return keygen_internal(level, dz, dz + 32);
}

Bytes encaps_internal(Level level, const Bytes& ek, const uint8_t m[32], Bytes& ct) {
  const auto& P = params(level);
  check(ek.size() == P.ek_bytes(), ErrorCode::BadArg, "mlkem: bad encapsulation key length");
  PolyVec t;
  check(decode_t(level, ek.data(), t), ErrorCode::BadArg, "mlkem: encapsulation key fails modulus check");
  uint8_t in[64], g[64];
  std::memcpy(in, m, 32);
  Bytes h = h256(ek.data(), ek.size());
  std::memcpy(in + 32, h.data(), 32);
  Sha3_512 G;
  G.absorb(in, 64);
  G.squeeze(g, 64);
  ct = Pke(P).encrypt(t, ek.data() + 384 * P.k, m, g + 32);
  return Bytes(g, g + 32);
}

Bytes encaps(Level level, const Bytes& ek, Bytes& ct) {
  uint8_t m[32];
  os_random(m, 32);
  return encaps_internal(level, ek, m, ct);
}

Bytes decaps(Level level, const Bytes& dk, const Bytes& ct) {
  const auto& P = params(level);
  check(dk.size() == P.dk_bytes(), ErrorCode::BadArg, "mlkem: bad decapsulation key length");
  check(ct.size() == P.ct_bytes(), ErrorCode::BadArg, "mlkem: bad ciphertext length");
  const size_t k384 = size_t(384) * P.k;
  const uint8_t* dk_pke = dk.data();
  const Bytes ek(dk.begin() + k384, dk.begin() + 2 * k384 + 32);
  const uint8_t* h = dk.data() + 2 * k384 + 32;
  const uint8_t* z = h + 32;
  check(ct_equal(h256(ek.data(), ek.size()).data(), h, 32), ErrorCode::BadArg, "mlkem: decapsulation key hash check");
  Pke pke(P);
  uint8_t m[32], in[64], g[64];
  pke.decrypt(dk_pke, ct, m);
  std::memcpy(in, m, 32);
  std::memcpy(in + 32, h, 32);
  Sha3_512 G;
  G.absorb(in, 64);
  G.squeeze(g, 64);
  Shake256 J;
  J.absorb(z, 32).absorb(ct);
  Bytes kbar = J.squeeze(32);
  PolyVec t;
  decode_t(Level(level), ek.data(), t);
  Bytes ct2 = pke.encrypt(t, ek.data() + k384, m, g + 32);
  // Constant-time select between K' and K_bar.
  const uint8_t eq = ct_equal(ct.data(), ct2.data(), ct.size()) ? 0xFF : 0x00;
  Bytes out(32);
  for (int i = 0; i < 32; ++i) out[i] = uint8_t((g[i] & eq) | (kbar[i] & ~eq));
  return out;
}

}  // namespace pqc_mpc::mlkem
