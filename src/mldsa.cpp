#include "pqc_mpc/mldsa.h"

#include "pqc_mpc/keccak.h"
#include "pqc_mpc/random.h"

namespace pqc_mpc::mldsa {

namespace {

const Params kParams[3] = {
    {Level::ML_DSA_44, "ML-DSA-44", 4, 4, 2, 39, 78, 1 << 17, (Q - 1) / 88, 80, 128},
    {Level::ML_DSA_65, "ML-DSA-65", 6, 5, 4, 49, 196, 1 << 19, (Q - 1) / 32, 55, 192},
    {Level::ML_DSA_87, "ML-DSA-87", 8, 7, 2, 60, 120, 1 << 19, (Q - 1) / 32, 75, 256},
};

struct Zetas {
  std::array<int32_t, 256> z;
  Zetas() {
    for (int m = 0; m < 256; ++m) {
      int br = 0;
      for (int i = 0; i < 8; ++i) br |= ((m >> i) & 1) << (7 - i);
      int64_t acc = 1, base = 1753;
      for (int e = br; e; e >>= 1) {
        if (e & 1) acc = acc * base % Q;
        base = base * base % Q;
      }
      z[m] = int32_t(acc);
    }
  }
};
const Zetas& zetas() {
  static const Zetas z;
  return z;
}

inline int32_t addq(int32_t a, int32_t b) {
  int32_t r = a + b;
  return r >= Q ? r - Q : r;
}
inline int32_t subq(int32_t a, int32_t b) {
  int32_t r = a - b;
  return r < 0 ? r + Q : r;
}
inline int32_t mulq(int64_t a, int64_t b) { return int32_t(a * b % Q); }

void pack(Bytes& out, const uint32_t* vals, size_t count, int bits) {
  uint64_t acc = 0;
  int nb = 0;
  for (size_t i = 0; i < count; ++i) {
    acc |= uint64_t(vals[i]) << nb;
    nb += bits;
    while (nb >= 8) {
      out.push_back(uint8_t(acc));
      acc >>= 8;
      nb -= 8;
    }
  }
  if (nb > 0) out.push_back(uint8_t(acc));
}

void unpack(const uint8_t* in, uint32_t* vals, size_t count, int bits) {
  uint64_t acc = 0;
  int nb = 0;
  const uint64_t mask = (uint64_t(1) << bits) - 1;
  for (size_t i = 0; i < count; ++i) {
    while (nb < bits) {
      acc |= uint64_t(*in++) << nb;
      nb += 8;
    }
    vals[i] = uint32_t(acc & mask);
    acc >>= bits;
    nb -= bits;
  }
}

// BitPack(w, a, b): packs b - w_i (w_i in [-a, b]) with bitlen(a+b) bits.
void bitpack_poly(Bytes& out, const Poly& p, int32_t b, int bits) {
  uint32_t v[N];
  for (int i = 0; i < N; ++i) v[i] = uint32_t(b - centered(p[i]));
  pack(out, v, N, bits);
}

void bitunpack_poly(const uint8_t* in, Poly& p, int32_t b, int bits) {
  uint32_t v[N];
  unpack(in, v, N, bits);
  for (int i = 0; i < N; ++i) p[i] = freeze(int64_t(b) - int64_t(v[i]));
}

Poly rej_ntt_poly(const uint8_t seed[34]) {
  Shake128 g;
  g.absorb(seed, 34);
  Poly a{};
  int j = 0;
  uint8_t buf[168];
  while (j < N) {
    g.squeeze(buf, sizeof(buf));
    for (int i = 0; i + 3 <= 168 && j < N; i += 3) {
      int32_t z = buf[i] | (buf[i + 1] << 8) | ((buf[i + 2] & 0x7F) << 16);
      if (z < Q) a[j++] = z;
    }
  }
  return a;
}

Poly rej_bounded_poly(const uint8_t seed[66], int eta) {
  Shake256 h;
  h.absorb(seed, 66);
  Poly a{};
  int j = 0;
  auto coeff = [eta](int b, int32_t& out) -> bool {
    if (eta == 2) {
      if (b < 15) {
        out = 2 - (b % 5);
        return true;
      }
    } else if (b < 9) {
      out = 4 - b;
      return true;
    }
    return false;
  };
  while (j < N) {
    uint8_t z;
    h.squeeze(&z, 1);
    int32_t c;
    if (coeff(z & 15, c)) a[j++] = freeze(c);
    if (j < N && coeff(z >> 4, c)) a[j++] = freeze(c);
  }
  return a;
}

void expand_s(const Params& P, const uint8_t rho_prime[64], PolyVec& s1, PolyVec& s2) {
  uint8_t seed[66];
  std::memcpy(seed, rho_prime, 64);
  s1.assign(P.l, Poly{});
  s2.assign(P.k, Poly{});
  for (int r = 0; r < P.l + P.k; ++r) {
    seed[64] = uint8_t(r);
    seed[65] = uint8_t(r >> 8);
    Poly p = rej_bounded_poly(seed, P.eta);
    if (r < P.l)
      s1[r] = p;
    else
      s2[r - P.l] = p;
  }
}

PolyVec expand_mask(const Params& P, const uint8_t rho2[64], int kappa) {
  const int c = P.gamma1_bits();
  PolyVec y(P.l);
  uint8_t seed[66];
  std::memcpy(seed, rho2, 64);
  Bytes v(size_t(32) * c);
  for (int r = 0; r < P.l; ++r) {
    int idx = kappa + r;
    seed[64] = uint8_t(idx);
    seed[65] = uint8_t(idx >> 8);
    Shake256 h;
    h.absorb(seed, 66);
    h.squeeze(v.data(), v.size());
    bitunpack_poly(v.data(), y[r], P.gamma1, c);
  }
  return y;
}

void hint_pack(Bytes& out, const Params& P, const std::vector<std::vector<uint8_t>>& h) {
  size_t base = out.size();
  out.resize(base + P.omega + P.k, 0);
  uint8_t* y = out.data() + base;
  int index = 0;
  for (int i = 0; i < P.k; ++i) {
    for (int j = 0; j < N; ++j)
      if (h[i][j]) y[index++] = uint8_t(j);
    y[P.omega + i] = uint8_t(index);
  }
}

bool hint_unpack(const uint8_t* y, const Params& P, std::vector<std::vector<uint8_t>>& h) {
  h.assign(P.k, std::vector<uint8_t>(N, 0));
  int index = 0;
  for (int i = 0; i < P.k; ++i) {
    int end = y[P.omega + i];
    if (end < index || end > P.omega) return false;
    int first = index;
    while (index < end) {
      if (index > first && y[index - 1] >= y[index]) return false;
      h[i][y[index]] = 1;
      ++index;
    }
  }
  for (int i = index; i < P.omega; ++i)
    if (y[i] != 0) return false;
  return true;
}

struct SecretKey {
  uint8_t rho[32], K[32];
  Bytes tr;
  PolyVec s1, s2, t0;
};

Bytes sk_encode(const Params& P, const uint8_t rho[32], const uint8_t K[32], const Bytes& tr, const PolyVec& s1,
                const PolyVec& s2, const PolyVec& t0) {
  Bytes out(rho, rho + 32);
  out.insert(out.end(), K, K + 32);
  out.insert(out.end(), tr.begin(), tr.end());
  for (auto& p : s1) bitpack_poly(out, p, P.eta, P.eta_bits());
  for (auto& p : s2) bitpack_poly(out, p, P.eta, P.eta_bits());
  for (auto& p : t0) bitpack_poly(out, p, 1 << (D - 1), D);
  return out;
}

SecretKey sk_decode(const Params& P, const Bytes& sk) {
  check(sk.size() == P.sk_bytes(), ErrorCode::BadArg, "ML-DSA: bad secret key length");
  SecretKey s;
  const uint8_t* p = sk.data();
  std::memcpy(s.rho, p, 32);
  std::memcpy(s.K, p + 32, 32);
  s.tr.assign(p + 64, p + 128);
  p += 128;
  const size_t eb = size_t(32) * P.eta_bits();
  s.s1.assign(P.l, Poly{});
  s.s2.assign(P.k, Poly{});
  s.t0.assign(P.k, Poly{});
  for (int i = 0; i < P.l; ++i, p += eb) bitunpack_poly(p, s.s1[i], P.eta, P.eta_bits());
  for (int i = 0; i < P.k; ++i, p += eb) bitunpack_poly(p, s.s2[i], P.eta, P.eta_bits());
  for (int i = 0; i < P.k; ++i, p += 32 * D) bitunpack_poly(p, s.t0[i], 1 << (D - 1), D);
  return s;
}

}  // namespace

const Params& params(Level level) {
  switch (level) {
    case Level::ML_DSA_44:
      return kParams[0];
    case Level::ML_DSA_65:
      return kParams[1];
    case Level::ML_DSA_87:
      return kParams[2];
  }
  fail(ErrorCode::BadArg, "unknown ML-DSA level");
}

Level level_from_int(int v) {
  if (v == 44) return Level::ML_DSA_44;
  if (v == 65) return Level::ML_DSA_65;
  if (v == 87) return Level::ML_DSA_87;
  fail(ErrorCode::BadArg, "unknown ML-DSA level");
}

int32_t inf_norm(const Poly& p) {
  int32_t m = 0;
  for (int32_t c : p) {
    int32_t v = centered(c);
    if (v < 0) v = -v;
    if (v > m) m = v;
  }
  return m;
}

int32_t inf_norm(const PolyVec& v) {
  int32_t m = 0;
  for (auto& p : v) m = std::max(m, inf_norm(p));
  return m;
}

void ntt(Poly& w) {
  const auto& Z = zetas().z;
  int m = 0;
  for (int len = 128; len >= 1; len >>= 1) {
    for (int start = 0; start < N; start += 2 * len) {
      int64_t z = Z[++m];
      for (int j = start; j < start + len; ++j) {
        int32_t t = mulq(z, w[j + len]);
        w[j + len] = subq(w[j], t);
        w[j] = addq(w[j], t);
      }
    }
  }
}

void intt(Poly& w) {
  const auto& Z = zetas().z;
  int m = 256;
  for (int len = 1; len < N; len <<= 1) {
    for (int start = 0; start < N; start += 2 * len) {
      int64_t z = Q - Z[--m];
      for (int j = start; j < start + len; ++j) {
        int32_t t = w[j];
        w[j] = addq(t, w[j + len]);
        w[j + len] = mulq(z, subq(t, w[j + len]));
      }
    }
  }
  for (int j = 0; j < N; ++j) w[j] = mulq(8347681, w[j]);
}

Poly pointwise(const Poly& a, const Poly& b) {
  Poly r;
  for (int i = 0; i < N; ++i) r[i] = mulq(a[i], b[i]);
  return r;
}

PolyVec matvec(const Matrix& a_hat, const PolyVec& v) {
  PolyVec vh = v;
  for (auto& p : vh) ntt(p);
  PolyVec out(a_hat.size(), Poly{});
  for (size_t r = 0; r < a_hat.size(); ++r) {
    Poly acc{};
    for (size_t s = 0; s < vh.size(); ++s) {
      Poly t = pointwise(a_hat[r][s], vh[s]);
      for (int i = 0; i < N; ++i) acc[i] = addq(acc[i], t[i]);
    }
    intt(acc);
    out[r] = acc;
  }
  return out;
}

Matrix expand_a(const uint8_t rho[32], const Params& P) {
  Matrix A(P.k, PolyVec(P.l));
  uint8_t seed[34];
  std::memcpy(seed, rho, 32);
  for (int r = 0; r < P.k; ++r)
    for (int s = 0; s < P.l; ++s) {
      seed[32] = uint8_t(s);
      seed[33] = uint8_t(r);
      A[r][s] = rej_ntt_poly(seed);
    }
  return A;
}

Challenge sample_in_ball(const uint8_t* ctilde, size_t len, int tau) {
  Shake256 h;
  h.absorb(ctilde, len);
  uint8_t s[8];
  h.squeeze(s, 8);
  uint64_t signs = 0;
  for (int i = 0; i < 8; ++i) signs |= uint64_t(s[i]) << (8 * i);
  Challenge c{};
  for (int i = N - tau; i < N; ++i) {
    uint8_t j;
    do {
      h.squeeze(&j, 1);
    } while (j > i);
    c[i] = c[j];
    c[j] = (signs & 1) ? -1 : 1;
    signs >>= 1;
  }
  return c;
}

Poly challenge_poly(const Challenge& c) {
  Poly p;
  for (int i = 0; i < N; ++i) p[i] = freeze(c[i]);
  return p;
}

void power2round(int32_t r, int32_t& r1, int32_t& r0) {
  int32_t rp = freeze(r);
  r0 = rp & ((1 << D) - 1);
  if (r0 > (1 << (D - 1))) r0 -= (1 << D);
  r1 = (rp - r0) >> D;
}

void decompose(int32_t r, int32_t gamma2, int32_t& r1, int32_t& r0) {
  int32_t rp = freeze(r);
  int32_t a = 2 * gamma2;
  r0 = rp % a;
  if (r0 > gamma2) r0 -= a;
  if (rp - r0 == Q - 1) {
    r1 = 0;
    r0 -= 1;
  } else {
    r1 = (rp - r0) / a;
  }
}

int32_t highbits(int32_t r, int32_t gamma2) {
  int32_t r1, r0;
  decompose(r, gamma2, r1, r0);
  return r1;
}

int32_t lowbits(int32_t r, int32_t gamma2) {
  int32_t r1, r0;
  decompose(r, gamma2, r1, r0);
  return r0;
}

bool make_hint(int32_t z, int32_t r, int32_t gamma2) {
  return highbits(r, gamma2) != highbits(freeze(int64_t(r) + z), gamma2);
}

int32_t use_hint(bool h, int32_t r, int32_t gamma2) {
  const int32_t m = (Q - 1) / (2 * gamma2);
  int32_t r1, r0;
  decompose(r, gamma2, r1, r0);
  if (h && r0 > 0) return (r1 + 1) % m;
  if (h && r0 <= 0) return (r1 - 1 + m) % m;
  return r1;
}

Bytes pk_encode(const uint8_t rho[32], const PolyVec& t1) {
  Bytes out(rho, rho + 32);
  for (auto& p : t1) {
    uint32_t v[N];
    for (int i = 0; i < N; ++i) v[i] = uint32_t(p[i]);
    pack(out, v, N, 10);
  }
  return out;
}

bool pk_decode(const Params& P, const Bytes& pk, uint8_t rho[32], PolyVec& t1) {
  if (pk.size() != P.pk_bytes()) return false;
  std::memcpy(rho, pk.data(), 32);
  t1.assign(P.k, Poly{});
  for (int i = 0; i < P.k; ++i) {
    uint32_t v[N];
    unpack(pk.data() + 32 + 320 * i, v, N, 10);
    for (int j = 0; j < N; ++j) t1[i][j] = int32_t(v[j]);
  }
  return true;
}

Bytes w1_encode(const PolyVec& w1, const Params& P) {
  Bytes out;
  for (auto& p : w1) {
    uint32_t v[N];
    for (int i = 0; i < N; ++i) v[i] = uint32_t(p[i]);
    pack(out, v, N, P.w1_bits());
  }
  return out;
}

Bytes sig_encode(const Params& P, const Bytes& ctilde, const PolyVec& z, const std::vector<std::vector<uint8_t>>& h) {
  Bytes out = ctilde;
  for (auto& p : z) bitpack_poly(out, p, P.gamma1, P.gamma1_bits());
  hint_pack(out, P, h);
  return out;
}

bool sig_decode(const Params& P, const Bytes& sig, Bytes& ctilde, PolyVec& z, std::vector<std::vector<uint8_t>>& h) {
  if (sig.size() != P.sig_bytes()) return false;
  const uint8_t* p = sig.data();
  ctilde.assign(p, p + P.ctilde_bytes());
  p += P.ctilde_bytes();
  z.assign(P.l, Poly{});
  for (int i = 0; i < P.l; ++i, p += 32 * P.gamma1_bits()) bitunpack_poly(p, z[i], P.gamma1, P.gamma1_bits());
  return hint_unpack(p, P, h);
}

KeyPair keygen_internal(Level level, const uint8_t xi[32]) {
  const Params& P = params(level);
  Shake256 h;
  h.absorb(xi, 32).absorb_u8(uint8_t(P.k)).absorb_u8(uint8_t(P.l));
  uint8_t seeds[128];
  h.squeeze(seeds, 128);
  const uint8_t* rho = seeds;
  const uint8_t* rho_prime = seeds + 32;
  const uint8_t* K = seeds + 96;
  Matrix A = expand_a(rho, P);
  PolyVec s1, s2;
  expand_s(P, rho_prime, s1, s2);
  PolyVec t = matvec(A, s1);
  PolyVec t1(P.k), t0(P.k);
  for (int i = 0; i < P.k; ++i)
    for (int j = 0; j < N; ++j) {
      t[i][j] = addq(t[i][j], s2[i][j]);
      power2round(t[i][j], t1[i][j], t0[i][j]);
      t0[i][j] = freeze(t0[i][j]);
    }
  KeyPair kp;
  kp.pk = pk_encode(rho, t1);
  Bytes tr = shake256(kp.pk, 64);
  kp.sk = sk_encode(P, rho, K, tr, s1, s2, t0);
  std::memset(seeds, 0, sizeof(seeds));
  return kp;
}

KeyPair keygen(Level level) {
  uint8_t xi[32];
  os_random(xi, 32);
  KeyPair kp = keygen_internal(level, xi);
  std::memset(xi, 0, 32);
  return kp;
}

Bytes format_message(const uint8_t* msg, size_t msg_len, const Bytes& ctx) {
  check(ctx.size() <= 255, ErrorCode::BadArg, "ML-DSA: context longer than 255 bytes");
  Bytes m;
  m.reserve(2 + ctx.size() + msg_len);
  m.push_back(0);
  m.push_back(uint8_t(ctx.size()));
  m.insert(m.end(), ctx.begin(), ctx.end());
  m.insert(m.end(), msg, msg + msg_len);
  return m;
}

Bytes compute_mu(const Bytes& tr, const Bytes& mprime) {
  Shake256 h;
  h.absorb(tr).absorb(mprime);
  return h.squeeze(64);
}

Bytes sign_internal(Level level, const Bytes& sk, const Bytes& mprime, const uint8_t rnd[32]) {
  const Params& P = params(level);
  SecretKey s = sk_decode(P, sk);
  Matrix A = expand_a(s.rho, P);
  PolyVec s1h = s.s1, s2h = s.s2, t0h = s.t0;
  for (auto& p : s1h) ntt(p);
  for (auto& p : s2h) ntt(p);
  for (auto& p : t0h) ntt(p);
  Bytes mu = compute_mu(s.tr, mprime);
  Shake256 hr;
  hr.absorb(s.K, 32).absorb(rnd, 32).absorb(mu);
  uint8_t rho2[64];
  hr.squeeze(rho2, 64);

  for (int kappa = 0; kappa < 0x10000; kappa += P.l) {
    PolyVec y = expand_mask(P, rho2, kappa);
    PolyVec w = matvec(A, y);
    PolyVec w1(P.k);
    for (int i = 0; i < P.k; ++i)
      for (int j = 0; j < N; ++j) w1[i][j] = highbits(w[i][j], P.gamma2);
    Shake256 hc;
    hc.absorb(mu).absorb(w1_encode(w1, P));
    Bytes ctilde = hc.squeeze(P.ctilde_bytes());
    Poly ch = challenge_poly(sample_in_ball(ctilde.data(), ctilde.size(), P.tau));
    ntt(ch);
    PolyVec z(P.l), r0(P.k), ct0(P.k);
    for (int i = 0; i < P.l; ++i) {
      Poly cs1 = pointwise(ch, s1h[i]);
      intt(cs1);
      for (int j = 0; j < N; ++j) z[i][j] = addq(y[i][j], cs1[j]);
    }
    PolyVec w_cs2(P.k);
    for (int i = 0; i < P.k; ++i) {
      Poly cs2 = pointwise(ch, s2h[i]);
      intt(cs2);
      for (int j = 0; j < N; ++j) {
        w_cs2[i][j] = subq(w[i][j], cs2[j]);
        r0[i][j] = freeze(lowbits(w_cs2[i][j], P.gamma2));
      }
    }
    if (inf_norm(z) >= P.gamma1 - P.beta || inf_norm(r0) >= P.gamma2 - P.beta) continue;
    std::vector<std::vector<uint8_t>> h(P.k, std::vector<uint8_t>(N, 0));
    int weight = 0;
    for (int i = 0; i < P.k; ++i) {
      ct0[i] = pointwise(ch, t0h[i]);
      intt(ct0[i]);
      for (int j = 0; j < N; ++j) {
        bool hb = make_hint(Q - ct0[i][j] == Q ? 0 : Q - ct0[i][j], addq(w_cs2[i][j], ct0[i][j]), P.gamma2);
        h[i][j] = hb;
        weight += hb;
      }
    }
    if (inf_norm(ct0) >= P.gamma2 || weight > P.omega) continue;
    return sig_encode(P, ctilde, z, h);
  }
  fail(ErrorCode::Crypto, "ML-DSA: signing did not terminate");
}

bool verify_internal(Level level, const Bytes& pk, const Bytes& mprime, const Bytes& sig) {
  const Params& P = params(level);
  uint8_t rho[32];
  PolyVec t1;
  if (!pk_decode(P, pk, rho, t1)) return false;
  Bytes ctilde;
  PolyVec z;
  std::vector<std::vector<uint8_t>> h;
  if (!sig_decode(P, sig, ctilde, z, h)) return false;
  if (inf_norm(z) >= P.gamma1 - P.beta) return false;
  Matrix A = expand_a(rho, P);
  Bytes tr = shake256(pk, 64);
  Bytes mu = compute_mu(tr, mprime);
  Poly ch = challenge_poly(sample_in_ball(ctilde.data(), ctilde.size(), P.tau));
  ntt(ch);
  PolyVec zh = z;
  for (auto& p : zh) ntt(p);
  PolyVec w1(P.k);
  for (int r = 0; r < P.k; ++r) {
    Poly acc{};
    for (int s = 0; s < P.l; ++s) {
      Poly t = pointwise(A[r][s], zh[s]);
      for (int i = 0; i < N; ++i) acc[i] = addq(acc[i], t[i]);
    }
    Poly t1s;
    for (int i = 0; i < N; ++i) t1s[i] = freeze(int64_t(t1[r][i]) << D);
    ntt(t1s);
    Poly ct1 = pointwise(ch, t1s);
    for (int i = 0; i < N; ++i) acc[i] = subq(acc[i], ct1[i]);
    intt(acc);
    for (int i = 0; i < N; ++i) w1[r][i] = use_hint(h[r][i], acc[i], P.gamma2);
  }
  Shake256 hc;
  hc.absorb(mu).absorb(w1_encode(w1, P));
  Bytes c2 = hc.squeeze(P.ctilde_bytes());
  return ct_equal(c2.data(), ctilde.data(), c2.size());
}

Bytes sign(Level level, const Bytes& sk, const uint8_t* msg, size_t len, const Bytes& ctx, bool deterministic) {
  uint8_t rnd[32] = {0};
  if (!deterministic) os_random(rnd, 32);
  return sign_internal(level, sk, format_message(msg, len, ctx), rnd);
}

bool verify(Level level, const Bytes& pk, const uint8_t* msg, size_t len, const Bytes& sig, const Bytes& ctx) {
  if (ctx.size() > 255) return false;
  return verify_internal(level, pk, format_message(msg, len, ctx), sig);
}

}  // namespace pqc_mpc::mldsa
