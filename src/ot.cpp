#include "pqc_mpc/ot.h"

#include "pqc_mpc/keccak.h"
#include "pqc_mpc/mpc.h"
#include "pqc_mpc/random.h"

#if defined(__aarch64__) && (defined(__ARM_FEATURE_AES) || defined(__ARM_FEATURE_CRYPTO))
#include <arm_neon.h>
#define PQMPC_CLMUL_NEON 1
#elif defined(__PCLMUL__)
#include <wmmintrin.h>
#define PQMPC_CLMUL_X86 1
#endif

namespace pqc_mpc::ot {

// ===================================================================== GF(2^k)

namespace {

inline void clmul64(uint64_t a, uint64_t b, uint64_t& lo, uint64_t& hi) {
#if defined(PQMPC_CLMUL_NEON)
  const uint64x2_t r = vreinterpretq_u64_p128(vmull_p64(poly64_t(a), poly64_t(b)));
  lo = vgetq_lane_u64(r, 0);
  hi = vgetq_lane_u64(r, 1);
#elif defined(PQMPC_CLMUL_X86)
  const __m128i r = _mm_clmulepi64_si128(_mm_set_epi64x(0, int64_t(a)), _mm_set_epi64x(0, int64_t(b)), 0);
  lo = uint64_t(_mm_cvtsi128_si64(r));
  hi = uint64_t(_mm_extract_epi64(r, 1));
#else
  // Portable fallback: 4-bit windows for the low word, bitwise for the high word.
  uint64_t tab[16];
  tab[0] = 0;
  tab[1] = b;
  for (int i = 2; i < 16; i += 2) {
    tab[i] = tab[i / 2] << 1;
    tab[i + 1] = tab[i] ^ b;
  }
  uint64_t l = 0;
  for (int s = 60; s >= 0; s -= 4) l = (l << 4) ^ tab[(a >> s) & 15];
  uint64_t h = 0;
  for (int i = 1; i < 64; ++i) h ^= (b >> (64 - i)) & (0 - ((a >> i) & 1));
  lo = l;
  hi = h;
#endif
}

#if PQMPC_LAMBDA_BITS == 128
constexpr int kTaps[3] = {1, 2, 7};  // x^128 = x^7 + x^2 + x + 1
#else
constexpr int kTaps[3] = {2, 5, 10};  // x^256 = x^10 + x^5 + x^2 + 1
#endif

}  // namespace

void gf_mul_acc(Wide& acc, const Block& a, const Block& b) {
  for (size_t i = 0; i < kBlockWords; ++i)
    for (size_t j = 0; j < kBlockWords; ++j) {
      uint64_t lo, hi;
      clmul64(a.w[i], b.w[j], lo, hi);
      acc.w[i + j] ^= lo;
      acc.w[i + j + 1] ^= hi;
    }
}

Block gf_reduce(const Wide& in) {
  Wide a = in;
  for (size_t w = 2 * kBlockWords - 1; w >= kBlockWords; --w) {
    const uint64_t v = a.w[w];
    a.w[w] = 0;
    const size_t lo = w - kBlockWords;
    uint64_t l = v, h = 0;
    for (int t : kTaps) {
      l ^= v << t;
      h ^= v >> (64 - t);
    }
    a.w[lo] ^= l;
    a.w[lo + 1] ^= h;
  }
  Block r;
  for (size_t i = 0; i < kBlockWords; ++i) r.w[i] = a.w[i];
  return r;
}

Block gf_mul(const Block& a, const Block& b) {
  Wide acc;
  gf_mul_acc(acc, a, b);
  return gf_reduce(acc);
}

// ===================================================================== hashing

CrHash::CrHash(const Bytes& sid, uint32_t domain) : domain_(domain) {
  Sha3_256 h;
  h.absorb_str("pqc_mpc/crhash/").absorb(sid).absorb_u32(domain);
  Bytes k = h.digest();
  std::memcpy(key_, k.data(), 32);
}

void CrHash::operator()(uint64_t tweak, const Block& x, Block& out, uint8_t& bit) const {
  // TurboSHAKE128(x || key || tweak || domain): one Keccak-p[1600, 12] call.
  uint64_t st[25] = {};
  constexpr size_t W = kBlockWords;
  for (size_t i = 0; i < W; ++i) st[i] = x.w[i];
  for (size_t i = 0; i < 4; ++i) st[W + i] = key_[i];
  st[W + 4] = tweak;
  st[W + 5] = uint64_t(domain_) | (uint64_t(0x1F) << 32);
  st[20] ^= uint64_t(0x80) << 56;
  keccak_p1600(st, 12);
  for (size_t i = 0; i < W; ++i) out.w[i] = st[i];
  bit = uint8_t(st[W] & 1);
}

void transpose64(uint64_t a[64]) {
  // Recursive block swap: at step j, exchange the off-diagonal j x j blocks.
  uint64_t m = 0x00000000FFFFFFFFULL;
  for (int j = 32; j != 0; j >>= 1, m ^= (m << j)) {
    for (int k = 0; k < 64; k = ((k | j) + 1) & ~j) {
      const uint64_t t = ((a[k] >> j) ^ a[k | j]) & m;
      a[k] ^= t << j;
      a[k | j] ^= t;
    }
  }
}

// ===================================================================== setup

mlkem::Level base_ot_kem() { return kLambdaBits >= 256 ? mlkem::Level::ML_KEM_1024 : mlkem::Level::ML_KEM_768; }

namespace {

inline uint8_t delta_bit(const Block& d, size_t c) { return uint8_t((d.w[c / 64] >> (c % 64)) & 1); }

void sample_vec(Keccak& xof, int k, mlkem::PolyVec& v) {
  v.assign(k, mlkem::Poly{});
  uint8_t buf[168];
  for (auto& p : v) {
    int n = 0;
    while (n < mlkem::N) {
      xof.squeeze(buf, sizeof(buf));
      for (size_t i = 0; i + 3 <= sizeof(buf) && n < mlkem::N; i += 3) {
        const int d1 = buf[i] | ((buf[i + 1] & 0x0F) << 8);
        const int d2 = (buf[i + 1] >> 4) | (buf[i + 2] << 4);
        if (d1 < mlkem::Q) p[n++] = int16_t(d1);
        if (d2 < mlkem::Q && n < mlkem::N) p[n++] = int16_t(d2);
      }
    }
  }
}

// H: {0,1}* -> public-key space (uniform t_hat), bound to the OT instance.
mlkem::PolyVec hash_to_key(const Bytes& sid, uint32_t recv, uint32_t send, uint32_t col, const uint8_t* r,
                           size_t len, int k) {
  Shake128 x;
  x.absorb_str("pqc_mpc/ot/h2k/").absorb(sid).absorb_u32(recv).absorb_u32(send).absorb_u32(col).absorb(r, len);
  mlkem::PolyVec v;
  sample_vec(x, k, v);
  return v;
}

OtSetup::Seed derive_seed(const Bytes& sid, uint32_t recv, uint32_t send, uint32_t col, uint8_t b, const Bytes& key) {
  Sha3_256 h;
  h.absorb_str("pqc_mpc/ot/seed/").absorb(sid).absorb_u32(recv).absorb_u32(send).absorb_u32(col).absorb_u8(b).absorb(key);
  Bytes d = h.digest();
  OtSetup::Seed s;
  std::memcpy(s.data(), d.data(), 32);
  return s;
}

void vec_add(mlkem::PolyVec& a, const mlkem::PolyVec& b, int sign) {
  for (size_t i = 0; i < a.size(); ++i)
    for (int j = 0; j < mlkem::N; ++j) {
      int v = a[i][j] + sign * b[i][j];
      v %= mlkem::Q;
      if (v < 0) v += mlkem::Q;
      a[i][j] = int16_t(v);
    }
}

}  // namespace

Task<std::shared_ptr<OtSetup>> base_ot_setup(Protocol& P, const std::vector<uint32_t>& moduli) {
  const uint32_t n = P.parties(), me = P.party();
  constexpr size_t kappa = kLambdaBits;
  auto S = std::make_shared<OtSetup>();
  S->n = n;
  S->me = me;
  Prg prg;
  prg.fill(S->gk.delta.w, kBlockBytes);
  for (uint32_t m : moduli) {
    std::vector<uint32_t> a(theta_for_modulus(m));
    for (auto& x : a) x = prg.uniform(m);
    S->gk.alphas.emplace_back(m, std::move(a));
  }
  S->sid = co_await agree_session_id(P, "ot-setup");
  S->send_seed.assign(n, {});
  S->recv_seed0.assign(n, {});
  S->recv_seed1.assign(n, {});
  S->extensions.assign(n, 0);
  S->arith_calls.assign(n, 0);

  // Choice bits: delta (kappa), then for each modulus the bits of each alpha_t.
  std::vector<uint8_t> choice;
  for (size_t c = 0; c < kappa; ++c) choice.push_back(delta_bit(S->gk.delta, c));
  for (auto& [m, a] : S->gk.alphas) {
    OtSetup::ArithOt A;
    A.modulus = m;
    A.theta = uint32_t(a.size());
    A.kbits = bit_length(m - 1);
    for (uint32_t t = 0; t < A.theta; ++t)
      for (uint32_t c = 0; c < A.kbits; ++c) choice.push_back(uint8_t((a[t] >> c) & 1));
    A.chooser.assign(n, {});
    A.prov0.assign(n, {});
    A.prov1.assign(n, {});
    S->arith.push_back(std::move(A));
  }
  const size_t total = choice.size();

  const auto L = base_ot_kem();
  const int k = mlkem::params(L).k;
  const size_t tb = size_t(384) * k;
  const size_t ctb = mlkem::params(L).ct_bytes();
  const auto others = P.everyone_else();

  // Round 1: base-OT receiver toward every peer, choice bits = my delta.
  std::vector<std::vector<Bytes>> dks(n);
  std::vector<Writer> w1(n);
  Bytes enc(tb);
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    dks[j].resize(total);
    for (size_t c = 0; c < total; ++c) {
      const uint8_t b = choice[c];
      auto kp = mlkem::keygen(L);
      mlkem::PolyVec tb_vec, other;
      mlkem::decode_t(L, kp.ek.data(), tb_vec);
      {
        uint8_t seed[32];
        prg.fill(seed, 32);
        Shake128 x;
        x.absorb(seed, 32);
        sample_vec(x, k, other);
      }
      Bytes other_enc(tb);
      mlkem::encode_t(other, other_enc.data());
      const auto h = hash_to_key(S->sid, me, j, uint32_t(c), other_enc.data(), tb, k);
      vec_add(tb_vec, h, -1);  // r_b = t_b - H(r_{1-b})
      mlkem::encode_t(tb_vec, enc.data());
      w1[j].raw(kp.ek.data() + tb, 32);  // rho
      if (b == 0) {
        w1[j].raw(enc.data(), tb);
        w1[j].raw(other_enc.data(), tb);
      } else {
        w1[j].raw(other_enc.data(), tb);
        w1[j].raw(enc.data(), tb);
      }
      dks[j][c] = std::move(kp.dk);
    }
  }
  auto in1 = co_await P.exchange(make_outbox(w1, others), others);

  // Round 2: base-OT sender toward every peer.
  std::vector<Writer> w2(n);
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    Reader rd(in1[j]);
    std::vector<OtSetup::Seed> s0(total), s1(total);
    for (size_t c = 0; c < total; ++c) {
      const uint8_t* rho = rd.ptr(32);
      const uint8_t* r0 = rd.ptr(tb);
      const uint8_t* r1 = rd.ptr(tb);
      mlkem::PolyVec v0, v1;
      check(mlkem::decode_t(L, r0, v0) && mlkem::decode_t(L, r1, v1), ErrorCode::Abort,
            "base OT: non-canonical key share from party " + std::to_string(j));
      vec_add(v0, hash_to_key(S->sid, j, me, uint32_t(c), r1, tb, k), +1);
      vec_add(v1, hash_to_key(S->sid, j, me, uint32_t(c), r0, tb, k), +1);
      for (int b = 0; b < 2; ++b) {
        Bytes ek(tb + 32);
        mlkem::encode_t(b ? v1 : v0, ek.data());
        std::memcpy(ek.data() + tb, rho, 32);
        Bytes ct;
        Bytes key = mlkem::encaps(L, ek, ct);
        (b ? s1 : s0)[c] = derive_seed(S->sid, j, me, uint32_t(c), uint8_t(b), key);
        w2[j].raw(ct.data(), ct.size());
      }
    }
    rd.expect_done();
    S->recv_seed0[j].assign(s0.begin(), s0.begin() + kappa);
    S->recv_seed1[j].assign(s1.begin(), s1.begin() + kappa);
    size_t off = kappa;
    for (auto& A : S->arith) {
      const size_t cols = size_t(A.theta) * A.kbits;
      A.prov0[j].assign(s0.begin() + off, s0.begin() + off + cols);
      A.prov1[j].assign(s1.begin() + off, s1.begin() + off + cols);
      off += cols;
    }
  }
  auto in2 = co_await P.exchange(make_outbox(w2, others), others);

  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    Reader rd(in2[j]);
    std::vector<OtSetup::Seed> mine(total);
    for (size_t c = 0; c < total; ++c) {
      const uint8_t* c0 = rd.ptr(ctb);
      const uint8_t* c1 = rd.ptr(ctb);
      const uint8_t b = choice[c];
      Bytes ct(b ? c1 : c0, (b ? c1 : c0) + ctb);
      Bytes key = mlkem::decaps(L, dks[j][c], ct);
      mine[c] = derive_seed(S->sid, me, j, uint32_t(c), b, key);
    }
    rd.expect_done();
    S->send_seed[j].assign(mine.begin(), mine.begin() + kappa);
    size_t off = kappa;
    for (auto& A : S->arith) {
      const size_t cols = size_t(A.theta) * A.kbits;
      A.chooser[j].assign(mine.begin() + off, mine.begin() + off + cols);
      off += cols;
    }
  }
  co_return S;
}

void OtSetup::require_usable() const {
  check(!retired, ErrorCode::State,
        "ot setup: retired after a failed run; run the setup protocol again (and replace key shares made under it)");
}

// ===================================================================== serialization

Bytes OtSetup::serialize() const {
  Writer w;
  w.raw("PQOT", 4);
  w.u32(3);
  w.u32(uint32_t(kLambdaBits));
  w.u32(n);
  w.u32(me);
  w.u8(retired ? 1 : 0);
  gk.serialize(w);
  w.bytes(sid);
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    w.u64(extensions[j]);
    for (size_t c = 0; c < kLambdaBits; ++c) {
      w.raw(send_seed[j][c].data(), 32);
      w.raw(recv_seed0[j][c].data(), 32);
      w.raw(recv_seed1[j][c].data(), 32);
    }
  }
  w.u32(uint32_t(arith.size()));
  for (auto& A : arith) {
    w.u32(A.modulus);
    w.u32(A.theta);
    w.u32(A.kbits);
    for (uint32_t j = 0; j < n; ++j) {
      if (j == me) continue;
      w.u64(arith_calls[j]);
      for (size_t c = 0; c < size_t(A.theta) * A.kbits; ++c) {
        w.raw(A.chooser[j][c].data(), 32);
        w.raw(A.prov0[j][c].data(), 32);
        w.raw(A.prov1[j][c].data(), 32);
      }
    }
  }
  return w.take();
}

std::shared_ptr<OtSetup> OtSetup::deserialize(const Bytes& b) {
  Reader r(b);
  check(std::memcmp(r.ptr(4), "PQOT", 4) == 0, ErrorCode::Format, "ot setup: bad magic");
  check(r.u32() == 3, ErrorCode::Format, "ot setup: unsupported version");
  check(r.u32() == kLambdaBits, ErrorCode::Format, "ot setup: lambda mismatch");
  auto S = std::make_shared<OtSetup>();
  S->n = r.u32();
  S->me = r.u32();
  const uint8_t retired_flag = r.u8();
  check(retired_flag <= 1, ErrorCode::Format, "ot setup: bad retired flag");
  S->retired = retired_flag != 0;
  check(S->n >= 2 && S->n <= 1024 && S->me < S->n, ErrorCode::Format, "ot setup: bad party indices");
  S->gk = GlobalKeys::deserialize(r);
  S->sid = r.bytes();
  S->send_seed.assign(S->n, {});
  S->recv_seed0.assign(S->n, {});
  S->recv_seed1.assign(S->n, {});
  S->extensions.assign(S->n, 0);
  for (uint32_t j = 0; j < S->n; ++j) {
    if (j == S->me) continue;
    S->extensions[j] = r.u64();
    S->send_seed[j].resize(kLambdaBits);
    S->recv_seed0[j].resize(kLambdaBits);
    S->recv_seed1[j].resize(kLambdaBits);
    for (size_t c = 0; c < kLambdaBits; ++c) {
      r.raw(S->send_seed[j][c].data(), 32);
      r.raw(S->recv_seed0[j][c].data(), 32);
      r.raw(S->recv_seed1[j][c].data(), 32);
    }
  }
  S->arith_calls.assign(S->n, 0);
  const uint32_t na = r.u32();
  check(na <= 16, ErrorCode::Format, "ot setup: too many moduli");
  for (uint32_t a = 0; a < na; ++a) {
    OtSetup::ArithOt A;
    A.modulus = r.u32();
    A.theta = r.u32();
    A.kbits = r.u32();
    check(A.modulus >= 3 && A.kbits == bit_length(A.modulus - 1) && A.theta >= 1 && A.theta <= 64 &&
              S->gk.alpha(A.modulus).size() == A.theta,
          ErrorCode::Format, "ot setup: bad arithmetic OT parameters");
    A.chooser.assign(S->n, {});
    A.prov0.assign(S->n, {});
    A.prov1.assign(S->n, {});
    const size_t cols = size_t(A.theta) * A.kbits;
    for (uint32_t j = 0; j < S->n; ++j) {
      if (j == S->me) continue;
      S->arith_calls[j] = r.u64();
      A.chooser[j].resize(cols);
      A.prov0[j].resize(cols);
      A.prov1[j].resize(cols);
      for (size_t c = 0; c < cols; ++c) {
        r.raw(A.chooser[j][c].data(), 32);
        r.raw(A.prov0[j][c].data(), 32);
        r.raw(A.prov1[j][c].data(), 32);
      }
    }
    S->arith.push_back(std::move(A));
  }
  r.expect_done();
  return S;
}

// ===================================================================== extension

namespace {

void expand_column(const OtSetup::Seed& seed, uint64_t ext, uint64_t* out, size_t words) {
  TurboShake128 x;
  x.absorb_str("pqc_mpc/ot/prg/").absorb(seed.data(), 32).absorb(&ext, 8);
  x.squeeze(out, words * 8);
}

// Columns (kappa x mw words) -> rows (mw*64 blocks).
std::vector<Block> cols_to_rows(const std::vector<uint64_t>& cols, size_t mw) {
  std::vector<Block> rows(mw * 64);
  uint64_t a[64];
  for (size_t g = 0; g < mw; ++g)
    for (size_t h = 0; h < kBlockWords; ++h) {
      for (size_t r = 0; r < 64; ++r) a[r] = cols[(64 * h + r) * mw + g];
      transpose64(a);
      for (size_t s = 0; s < 64; ++s) rows[64 * g + s].w[h] = a[s];
    }
  return rows;
}

std::vector<Block> chi_values(const uint8_t seed[32], size_t count) {
  TurboShake128 x;
  x.absorb_str("pqc_mpc/ot/kos/").absorb(seed, 32);
  std::vector<Block> v(count);
  x.squeeze(v.data(), count * kBlockBytes);
  return v;
}

}  // namespace

namespace {
// With per_peer set, the choice bits are fresh and independent for every peer
// (and `choice` is ignored); otherwise `choice` is used toward everyone.
Task<void> cot_extend_impl(Protocol& P, OtSetup& S, size_t m, const std::vector<uint8_t>& choice, BoolShares& out,
                           std::vector<std::vector<uint8_t>>* per_peer) {
  const uint32_t n = P.parties(), me = P.party();
  // Reserve this call's PRG streams before anything is sent: a run that fails
  // or is abandoned must never reuse them with different choice bits.
  const std::vector<uint64_t> ext = S.extensions;
  for (uint32_t j = 0; j < n; ++j)
    if (j != me) ++S.extensions[j];
  constexpr size_t kappa = kLambdaBits;
  const size_t mw = (m + kappa + 40 + 63) / 64;
  const size_t rows = mw * 64;
  const auto others = P.everyone_else();
  Prg prg;

  // Round 1 (receiver): u^c = G(k0_c) ^ G(k1_c) ^ x.
  std::vector<std::vector<uint64_t>> xcol(n), tcol(n);
  std::vector<Writer> w1(n);
  std::vector<uint64_t> g1(mw), u(mw);
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    auto& x = xcol[j];
    x.assign(mw, 0);
    prg.fill(x.data(), mw * 8);  // random padding choices (independent per peer)
    for (size_t i = 0; i < m && !per_peer; ++i) {
      const uint64_t bit = uint64_t(1) << (i % 64);
      x[i / 64] = (x[i / 64] & ~bit) | (choice[i] ? bit : 0);
    }
    tcol[j].assign(kappa * mw, 0);
    for (size_t c = 0; c < kappa; ++c) {
      uint64_t* t = tcol[j].data() + c * mw;
      expand_column(S.recv_seed0[j][c], ext[j], t, mw);
      expand_column(S.recv_seed1[j][c], ext[j], g1.data(), mw);
      for (size_t i = 0; i < mw; ++i) u[i] = t[i] ^ g1[i] ^ x[i];
      w1[j].raw(u.data(), mw * 8);
    }
  }
  auto in1 = co_await P.exchange(make_outbox(w1, others), others);

  // Round 2 (sender): q^c = G(k_{delta_c}) ^ delta_c * u^c; send a fresh KOS seed.
  std::vector<std::vector<uint64_t>> qcol(n);
  std::vector<std::array<uint8_t, 32>> chi_seed(n);
  std::vector<Writer> w2(n);
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    Reader rd(in1[j]);
    qcol[j].assign(kappa * mw, 0);
    for (size_t c = 0; c < kappa; ++c) {
      const uint8_t* up = rd.ptr(mw * 8);
      uint64_t* q = qcol[j].data() + c * mw;
      expand_column(S.send_seed[j][c], ext[j], q, mw);
      if (delta_bit(S.gk.delta, c)) {
        std::memcpy(u.data(), up, mw * 8);
        for (size_t i = 0; i < mw; ++i) q[i] ^= u[i];
      }
    }
    rd.expect_done();
    prg.fill(chi_seed[j].data(), 32);
    w2[j].raw(chi_seed[j].data(), 32);
  }
  auto in2 = co_await P.exchange(make_outbox(w2, others), others);

  // Round 3 (receiver): rows, KOS check values.
  out = BoolShares(n, me, m);
  if (per_peer)
    per_peer->assign(n, {});
  else
    out.bit = choice;
  std::vector<Writer> w3(n);
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    check(in2[j].size() == 32, ErrorCode::Format, "cot: bad KOS seed");
    std::vector<Block> t = cols_to_rows(tcol[j], mw);
    tcol[j].clear();
    tcol[j].shrink_to_fit();
    const auto chi = chi_values(in2[j].data(), rows);
    Block xt;
    Wide tt;
    for (size_t i = 0; i < rows; ++i) {
      if ((xcol[j][i / 64] >> (i % 64)) & 1) xt ^= chi[i];
      gf_mul_acc(tt, chi[i], t[i]);
    }
    const Block ttr = gf_reduce(tt);
    w3[j].raw(xt.w, kBlockBytes);
    w3[j].raw(ttr.w, kBlockBytes);
    for (size_t i = 0; i < m; ++i) out.M(j, i) = t[i];
    if (per_peer) {
      auto& pb = (*per_peer)[j];
      pb.resize(m);
      for (size_t i = 0; i < m; ++i) pb[i] = uint8_t((xcol[j][i / 64] >> (i % 64)) & 1);
    }
  }
  auto in3 = co_await P.exchange(make_outbox(w3, others), others);

  // Sender: verify q~ = t~ ^ x~ * delta.
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    std::vector<Block> q = cols_to_rows(qcol[j], mw);
    qcol[j].clear();
    qcol[j].shrink_to_fit();
    const auto chi = chi_values(chi_seed[j].data(), rows);
    Wide qt;
    for (size_t i = 0; i < rows; ++i) gf_mul_acc(qt, chi[i], q[i]);
    Reader rd(in3[j]);
    Block xt, ttr;
    rd.raw(xt.w, kBlockBytes);
    rd.raw(ttr.w, kBlockBytes);
    rd.expect_done();
    if (gf_reduce(qt) != (ttr ^ gf_mul(xt, S.gk.delta)))
      fail(ErrorCode::Abort, "cot: KOS consistency check failed for party " + std::to_string(j));
    for (size_t i = 0; i < m; ++i) out.K(j, i) = q[i];
  }
}
}  // namespace

Task<void> cot_extend_all(Protocol& P, OtSetup& S, const std::vector<uint8_t>& choice, BoolShares& out) {
  check(S.n == P.parties() && S.me == P.party(), ErrorCode::BadArg, "cot: setup does not match protocol");
  S.require_usable();
  try {
    co_await cot_extend_impl(P, S, choice.size(), choice, out, nullptr);
  } catch (...) {
    S.retired = true;  // a failed run may have leaked about delta: no further use
    throw;
  }
}

Task<void> cot_extend_random(Protocol& P, OtSetup& S, size_t count, BoolShares& out,
                             std::vector<std::vector<uint8_t>>& bits) {
  check(S.n == P.parties() && S.me == P.party(), ErrorCode::BadArg, "cot: setup does not match protocol");
  S.require_usable();
  try {
    co_await cot_extend_impl(P, S, count, {}, out, &bits);
  } catch (...) {
    S.retired = true;
    throw;
  }
}

// ===================================================================== COPE

uint32_t bit_length(uint64_t v) {
  uint32_t b = 0;
  while (v) {
    ++b;
    v >>= 1;
  }
  return b;
}

const OtSetup::ArithOt& OtSetup::arith_for(uint32_t modulus) const {
  for (auto& A : arith)
    if (A.modulus == modulus) return A;
  fail(ErrorCode::BadArg, "ot setup: no arithmetic OTs for modulus " + std::to_string(modulus));
}

namespace {
void expand_field(const OtSetup::Seed& seed, uint64_t call, uint32_t modulus, size_t count, std::vector<uint32_t>& out) {
  TurboShake128 x;
  x.absorb_str("pqc_mpc/ot/cope/").absorb(seed.data(), 32).absorb(&call, 8).absorb_u32(modulus);
  std::vector<uint64_t> raw(count);
  x.squeeze(raw.data(), count * 8);
  out.resize(count);
  for (size_t i = 0; i < count; ++i) out[i] = uint32_t(raw[i] % modulus);  // bias < 2^-40
}
}  // namespace

namespace {
Task<ArithShares> auth_inputs_impl(Protocol& P, OtSetup& S, uint32_t modulus, const std::vector<uint32_t>& mine) {
  const uint32_t n = P.parties(), me = P.party();
  const auto& A = S.arith_for(modulus);
  const auto& alpha = S.gk.alpha(modulus);
  const size_t L = mine.size();
  const uint32_t m = modulus;
  // Reserve this call's pads before anything is sent (see cot_extend_all).
  const std::vector<uint64_t> calls = S.arith_calls;
  for (uint32_t j = 0; j < n; ++j)
    if (j != me) ++S.arith_calls[j];
  const auto others = P.everyone_else();
  ArithShares out(n, me, m, A.theta, L);
  out.val = mine;
  std::vector<uint32_t> pow2(A.kbits);
  for (uint32_t c = 0; c < A.kbits; ++c) pow2[c] = uint32_t((uint64_t(1) << c) % m);

  // Provider: u = G0 - G1 + x for every column; my MAC M_t = -sum_c 2^c G0.
  std::vector<Writer> w(n);
  std::vector<uint32_t> g0, g1, u(L);
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    const uint64_t call = calls[j];
    for (uint32_t t = 0; t < A.theta; ++t) {
      uint32_t* mac = out.mac_row(j, t);
      for (uint32_t c = 0; c < A.kbits; ++c) {
        const size_t col = size_t(t) * A.kbits + c;
        expand_field(A.prov0[j][col], call, m, L, g0);
        expand_field(A.prov1[j][col], call, m, L, g1);
        for (size_t i = 0; i < L; ++i) {
          u[i] = add_mod(sub_mod(g0[i], g1[i], m), mine[i], m);
          mac[i] = sub_mod(mac[i], mul_mod(pow2[c], g0[i], m), m);
        }
        w[j].raw(u.data(), L * 4);
      }
    }
  }
  auto in = co_await P.exchange(make_outbox(w, others), others);

  // Key holder: q = G_{alpha bit} (+ u if the bit is 1) = G0 + bit * x; K_t = -sum_c 2^c q.
  std::vector<uint32_t> q;
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    const uint64_t call = calls[j];
    Reader rd(in[j]);
    for (uint32_t t = 0; t < A.theta; ++t) {
      uint32_t* key = out.key_row(j, t);
      for (uint32_t c = 0; c < A.kbits; ++c) {
        const size_t col = size_t(t) * A.kbits + c;
        rd.raw(u.data(), L * 4);
        expand_field(A.chooser[j][col], call, m, L, q);
        const bool bit = (alpha[t] >> c) & 1;
        for (size_t i = 0; i < L; ++i) {
          check(u[i] < m, ErrorCode::Abort, "auth_inputs: malformed correction from party " + std::to_string(j));
          const uint32_t qi = bit ? add_mod(q[i], u[i], m) : q[i];
          key[i] = sub_mod(key[i], mul_mod(pow2[c], qi, m), m);
        }
      }
    }
    rd.expect_done();
  }
  co_return out;
}
}  // namespace

Task<ArithShares> auth_inputs(Protocol& P, OtSetup& S, uint32_t modulus, const std::vector<uint32_t>& mine) {
  check(S.n == P.parties() && S.me == P.party(), ErrorCode::BadArg, "auth_inputs: setup does not match protocol");
  S.arith_for(modulus);  // BadArg if the setup has no OTs for this modulus
  for (uint32_t x : mine) check(x < modulus, ErrorCode::BadArg, "auth_inputs: value out of range");
  S.require_usable();
  try {
    co_return co_await auth_inputs_impl(P, S, modulus, mine);
  } catch (...) {
    S.retired = true;  // see cot_extend_all
    throw;
  }
}

}  // namespace pqc_mpc::ot
