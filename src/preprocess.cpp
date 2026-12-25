#include "pqc_mpc/preprocess.h"

#include <cmath>
#include <algorithm>
#include <numeric>

#include "pqc_mpc/keccak.h"
#include "pqc_mpc/mpc.h"
#include "pqc_mpc/parallel.h"
#include "pqc_mpc/random.h"
#include "pqc_mpc/silent_ot.h"

namespace pqc_mpc::pre {

namespace {

constexpr uint32_t kSetupCode = 0x50534554;       // "PSET"
constexpr uint32_t kPreprocessCode = 0x50505250;  // "PPRP"

Bytes tagged(const Bytes& sid, const std::string& tag) {
  Sha3_256 h;
  h.absorb_str("pqc_mpc/pre/sid/").absorb(sid).absorb(tag.data(), tag.size());
  return h.digest();
}

// Every party sends its digest of a value that must be identical everywhere
// (emulated broadcast); any mismatch aborts.
Task<void> echo_check(Protocol& P, const Bytes& digest, const char* what) {
  std::vector<Writer> w(P.parties());
  const auto others = P.everyone_else();
  for (uint32_t j = 0; j < P.parties(); ++j)
    if (others[j]) w[j].raw(digest.data(), digest.size());
  auto in = co_await P.exchange(make_outbox(w, others), others);
  for (uint32_t j = 0; j < P.parties(); ++j)
    if (others[j] && (in[j].size() != digest.size() || !ct_equal(in[j].data(), digest.data(), digest.size())))
      fail(ErrorCode::Abort, std::string("echo check failed (") + what + ") with party " + std::to_string(j));
}

Bytes bits_digest(const std::vector<uint8_t>& v) {
  Writer w;
  w.bits(v);
  return sha3_256(w.data());
}

std::vector<Block> expand_blocks(const Bytes& seed, const char* tag, size_t count) {
  TurboShake128 x;
  x.absorb_str("pqc_mpc/pre/expand/").absorb_str(tag).absorb(seed);
  std::vector<Block> v(count);
  x.squeeze(v.data(), count * kBlockBytes);
  return v;
}

// My share of y * Delta (Delta = XOR of all global keys):
// y_me * Delta_me ^ sum_{j != me} (K_me[y_j] ^ M_j[y_me]).
Block times_delta(const BoolShares& s, size_t i, const Block& my_delta) {
  Block f = masked(s.bit[i], my_delta);
  for (uint32_t j = 0; j < s.n; ++j)
    if (j != s.me) f ^= s.K(j, i) ^ s.M(j, i);
  return f;
}

inline uint64_t tweak(size_t i, uint32_t sender, uint32_t receiver) {
  return (uint64_t(i) << 20) | (uint64_t(sender) << 10) | receiver;
}

}  // namespace

testing::Faults& testing::faults() {
  static Faults f;
  return f;
}

uint32_t bucket_size(size_t L, uint32_t rho) {
  const double lg = std::log2(double(std::max<size_t>(L, 2)));
  const uint32_t B = uint32_t(std::ceil(1.0 + double(rho) / lg));
  return std::max<uint32_t>(B, 2);
}

Task<Bytes> coin_toss(Protocol& P, const Bytes& sid, const std::string& tag) {
  const uint32_t n = P.parties(), me = P.party();
  const auto others = P.everyone_else();
  uint8_t mine[32];
  os_random(mine, 32);
  auto commit = [&](uint32_t who, const uint8_t* r) {
    Sha3_256 h;
    h.absorb_str("pqc_mpc/pre/coin/").absorb(sid).absorb(tag.data(), tag.size()).absorb_u32(who).absorb(r, 32);
    return h.digest();
  };
  std::vector<Writer> w1(n), w2(n);
  const Bytes my_commit = commit(me, mine);
  for (uint32_t j = 0; j < n; ++j)
    if (others[j]) w1[j].raw(my_commit.data(), 32);
  auto c = co_await P.exchange(make_outbox(w1, others), others);
  for (uint32_t j = 0; j < n; ++j)
    if (others[j]) w2[j].raw(mine, 32);
  auto r = co_await P.exchange(make_outbox(w2, others), others);
  Sha3_256 out;
  out.absorb_str("pqc_mpc/pre/coin-out/").absorb(sid).absorb(tag.data(), tag.size());
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) {
      out.absorb(mine, 32);
      continue;
    }
    check(c[j].size() == 32 && r[j].size() == 32, ErrorCode::Format, "coin toss: bad message");
    if (!ct_equal(commit(j, r[j].data()).data(), c[j].data(), 32))
      fail(ErrorCode::Abort, "coin toss: opening does not match commitment from party " + std::to_string(j));
    out.absorb(r[j]);
  }
  co_return out.digest();
}

// ------------------------------------------------------------------ chained coins

namespace {
Bytes coin_commitment(uint32_t who, uint64_t index, const uint8_t* r) {
  Sha3_256 h;
  h.absorb_str("pqc_mpc/pre/coin-chain/").absorb_u32(who).absorb(&index, 8).absorb(r, 32);
  return h.digest();
}

ot::CotPool& coin_pool(ot::OtSetup& S) {
  check(S.pool != nullptr, ErrorCode::State, "preprocessing: no pool scope for chained coins");
  return *S.pool;
}

// One round of commitments to the first coin share; later coins need none.
Task<void> coin_prime(Protocol& P, ot::OtSetup& S) {
  ot::CotPool& C = coin_pool(S);
  if (C.coin_primed) co_return;
  const uint32_t n = P.parties(), me = P.party();
  const auto others = P.everyone_else();
  os_random(C.coin_mine, 32);
  const Bytes mc = coin_commitment(me, C.coin_index, C.coin_mine);
  std::vector<Writer> w(n);
  for (uint32_t j = 0; j < n; ++j)
    if (others[j]) w[j].raw(mc.data(), 32);
  auto in = co_await P.exchange(make_outbox(w, others), others);
  C.coin_commit.assign(n, Bytes());
  for (uint32_t j = 0; j < n; ++j) {
    if (!others[j]) continue;
    check(in[j].size() == 32, ErrorCode::Format, "coin chain: bad commitment");
    C.coin_commit[j] = in[j];
  }
  C.coin_primed = true;
}

// Appends my reveal for the current coin (and my commitment to the next one)
// to every peer's message. Call once per coin, then coin_take.
void coin_put(Protocol& P, ot::OtSetup& S, std::vector<Writer>& w) {
  ot::CotPool& C = coin_pool(S);
  check(C.coin_primed, ErrorCode::State, "coin chain: not primed");
  os_random(C.coin_next, 32);
  const Bytes nc = coin_commitment(P.party(), C.coin_index + 1, C.coin_next);
  for (uint32_t j = 0; j < P.parties(); ++j)
    if (j != P.party()) {
      w[j].raw(C.coin_mine, 32);
      w[j].raw(nc.data(), 32);
    }
}

// Reads every peer's reveal, checks it against the earlier commitment and
// returns the coin; advances the chain.
Bytes coin_take(Protocol& P, ot::OtSetup& S, const Bytes& sid, const std::string& tag, std::vector<Reader>& rd) {
  ot::CotPool& C = coin_pool(S);
  const uint32_t n = P.parties(), me = P.party();
  Sha3_256 out;
  out.absorb_str("pqc_mpc/pre/coin-chain-out/").absorb(sid).absorb(tag.data(), tag.size()).absorb(&C.coin_index, 8);
  std::vector<Bytes> next(n);
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) {
      out.absorb(C.coin_mine, 32);
      continue;
    }
    const uint8_t* r = rd[j].ptr(32);
    const uint8_t* nc = rd[j].ptr(32);
    if (!ct_equal(coin_commitment(j, C.coin_index, r).data(), C.coin_commit[j].data(), 32))
      fail(ErrorCode::Abort, "coin chain: opening does not match commitment from party " + std::to_string(j));
    out.absorb(r, 32);
    next[j].assign(nc, nc + 32);
  }
  C.coin_commit = std::move(next);
  std::memcpy(C.coin_mine, C.coin_next, 32);
  ++C.coin_index;
  return out.digest();
}

// A coin on its own: one round once the chain is primed.
Task<Bytes> chained_coin(Protocol& P, ot::OtSetup& S, const Bytes& sid, const std::string& tag) {
  co_await coin_prime(P, S);
  const auto others = P.everyone_else();
  std::vector<Writer> w(P.parties());
  coin_put(P, S, w);
  auto in = co_await P.exchange(make_outbox(w, others), others);
  auto rd = make_readers(in);
  Bytes seed = coin_take(P, S, sid, tag, rd);
  for (uint32_t j = 0; j < P.parties(); ++j)
    if (others[j]) rd[j].expect_done();
  co_return seed;
}

Bytes derive(const Bytes& seed, const char* tag) {
  Sha3_256 h;
  h.absorb_str("pqc_mpc/pre/derive/").absorb_str(tag).absorb(seed);
  return h.digest();
}
}  // namespace

// ------------------------------------------------------------------ aBits

namespace {
Task<BoolShares> abits_impl(Protocol& P, ot::OtSetup& S, const Bytes& sid, size_t count) {
  const uint32_t n = P.parties(), me = P.party();
  const size_t total = count + kRhoBits;
  Prg prg;
  std::vector<uint8_t> x(total);
  prg.fill(x.data(), total);
  for (auto& b : x) b &= 1;
  // Unique per call under one sid: the IKNP stream counter, and for the silent
  // extension (which does not advance it) the number of OTs served so far.
  const std::string call =
      std::to_string(S.extensions[me == 0 ? 1 : 0]) + "." + std::to_string(S.pool ? S.pool->served : 0);
  BoolShares sh;
  co_await coin_prime(P, S);
  co_await ot::cot_all(P, S, x, sh);

  // Consistency: open rho random combinations, each masked by one extra bit,
  // and compare the opened values across parties. The coin is revealed only
  // after every party's choice bits are fixed.
  const Bytes seed = co_await chained_coin(P, S, sid, "abits/" + call);
  std::vector<uint64_t> sel(count);
  {
    TurboShake128 xof;
    xof.absorb_str("pqc_mpc/pre/abit-sel/").absorb(seed);
    xof.squeeze(sel.data(), count * 8);
  }
  BoolShares chk(n, me, kRhoBits);
  for (uint32_t c = 0; c < kRhoBits; ++c) chk.set(c, sh, count + c);
  {
    // chk[c] ^= XOR of the bits i whose selector has bit c set. Bucket every
    // bit by the bytes of its selector first (one XOR per byte instead of one
    // per set selector bit), then fold the buckets into the combinations.
    constexpr size_t nby = (kRhoBits + 7) / 8;
    struct Buckets {
      std::vector<Block> m, k;
      std::vector<uint8_t> b;
    };
    std::vector<Buckets> bk(threads());
    parallel_for(count, [&](size_t lo, size_t hi, unsigned th) {
      auto& t = bk[th];
      t.m.assign(size_t(n) * nby * 256, Block());
      t.k.assign(size_t(n) * nby * 256, Block());
      t.b.assign(nby * 256, 0);
      for (size_t i = lo; i < hi; ++i) {
        const uint64_t s = sel[i];
        for (size_t p = 0; p < nby; ++p) {
          const size_t v = (s >> (8 * p)) & 255;
          t.b[p * 256 + v] ^= sh.bit[i];
          for (uint32_t j = 0; j < n; ++j) {
            if (j == me) continue;
            t.m[(j * nby + p) * 256 + v] ^= sh.M(j, i);
            t.k[(j * nby + p) * 256 + v] ^= sh.K(j, i);
          }
        }
      }
    });
    for (auto& t : bk) {
      if (t.b.empty()) continue;
      for (uint32_t c = 0; c < kRhoBits; ++c) {
        const size_t p = c / 8;
        for (size_t v = 0; v < 256; ++v) {
          if (!((v >> (c % 8)) & 1)) continue;
          chk.bit[c] ^= t.b[p * 256 + v];
          for (uint32_t j = 0; j < n; ++j) {
            if (j == me) continue;
            chk.M(j, c) ^= t.m[(j * nby + p) * 256 + v];
            chk.K(j, c) ^= t.k[(j * nby + p) * 256 + v];
          }
        }
      }
    }
  }
  const auto opened = co_await open_to_all(P, S.gk, chk);
  co_await echo_check(P, bits_digest(opened), "aBit consistency");
  sh.truncate(count);
  co_return sh;
}
}  // namespace

// Public entry points: any failure retires the setup (see OtSetup::retired).
Task<BoolShares> abits(Protocol& P, ot::OtSetup& S, const Bytes& sid, size_t count) {
  S.require_usable();
  ot::PoolScope scope(S);
  try {
    co_return co_await abits_impl(P, S, sid, count);
  } catch (...) {
    S.retired = true;
    throw;
  }
}

// ------------------------------------------------------------------ leaky AND

namespace {
// With B > 0, the call also prepares bucketing (L = B * buckets): it derives
// the bucket permutation from the same coin as the check and opens the y
// differences in the round that commits the check value. `idx` and `dopen`
// receive the permutation and the opened differences.
Task<void> leaky_triples_impl(Protocol& P, ot::OtSetup& S, const Bytes& sid, size_t L, BoolShares& x, BoolShares& y,
                              BoolShares& z, uint32_t B = 0, std::vector<size_t>* idx = nullptr,
                              std::vector<uint8_t>* dopen = nullptr) {
  const uint32_t n = P.parties(), me = P.party();
  const Block& D = S.gk.delta;
  const auto others = P.everyone_else();
  BoolShares ab = co_await abits(P, S, sid, 3 * L);
  x = ab.slice(0, L);
  y = ab.slice(L, L);
  BoolShares r = ab.slice(2 * L, L);
  ab = BoolShares();
  const ot::CrHash H(sid, 1);

  // Half-AND on bits (shares of x_j * y_i) and on check values (shares of
  // x_j * Phi_i) share one hash call per key. Only the low kLeakyCheckBits of
  // Phi_i and of the hash take part in the check (see preprocess.h), so each
  // triple costs that many bits per peer instead of a full block.
  constexpr size_t CB = kLeakyCheckBytes;
  constexpr uint64_t CM = kLeakyCheckBits == 64 ? ~uint64_t(0) : (uint64_t(1) << kLeakyCheckBits) - 1;
  std::vector<uint64_t> phi(L), G(L, 0);
  std::vector<uint8_t> v(L, 0), hb(L);
  for (size_t i = 0; i < L; ++i) phi[i] = times_delta(y, i, D).w[0] & CM;
  std::vector<Writer> w(n);
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    std::vector<uint8_t> U(L * CB);
    parallel_for(L, [&](size_t lo, size_t hi, unsigned) {
      for (size_t i = lo; i < hi; ++i) {
        Block h0, h1;
        uint8_t b0, b1;
        const Block& K = x.K(j, i);
        H(tweak(i, me, j), K, h0, b0);
        H(tweak(i, me, j), K ^ D, h1, b1);
        hb[i] = b0 ^ b1 ^ y.bit[i];
        v[i] ^= b0;
        const uint64_t u = (h0.w[0] ^ h1.w[0] ^ phi[i]) & CM;
        std::memcpy(&U[i * CB], &u, CB);
        G[i] ^= h0.w[0] & CM;
      }
    });
    if (testing::faults().party == int(me) && testing::faults().flip_half_and && j == (me + 1) % n)
      for (auto& bb : hb) bb ^= 1;
    if (testing::faults().party == int(me) && testing::faults().corrupt_check && j == (me + 1) % n)
      for (size_t i = 0; i < L; ++i) U[i * CB + CB - 1] ^= 1;
    w[j].bits_raw(hb.data(), L);
    w[j].raw(U.data(), L * CB);
  }
  auto in = co_await P.exchange(make_outbox(w, others), others);
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    Reader rd(in[j]);
    const auto hj = rd.bits_raw(L);
    const uint8_t* up = rd.ptr(L * CB);
    rd.expect_done();
    parallel_for(L, [&](size_t lo, size_t hi, unsigned) {
      for (size_t i = lo; i < hi; ++i) {
        Block hm;
        uint64_t uj = 0;
        uint8_t bm;
        std::memcpy(&uj, up + i * CB, CB);
        H(tweak(i, j, me), x.M(j, i), hm, bm);
        v[i] ^= bm ^ (x.bit[i] & hj[i]);
        G[i] ^= (hm.w[0] ^ (x.bit[i] ? uj : 0)) & CM;
      }
    });
  }

  // z = x*y (if everyone was honest); publish d = z ^ r and set <z> = <r> ^ d.
  std::vector<uint8_t> d(L);
  for (size_t i = 0; i < L; ++i) {
    if (x.bit[i]) G[i] ^= phi[i];
    d[i] = uint8_t((x.bit[i] & y.bit[i]) ^ v[i] ^ r.bit[i]);
  }
  std::vector<Writer> wd(n);
  for (uint32_t j = 0; j < n; ++j)
    if (others[j]) wd[j].bits_raw(d.data(), L);
  auto ind = co_await P.exchange(make_outbox(wd, others), others);
  for (uint32_t j = 0; j < n; ++j) {
    if (!others[j]) continue;
    Reader rd(ind[j]);
    const auto dj = rd.bits_raw(L);
    rd.expect_done();
    for (size_t i = 0; i < L; ++i) d[i] ^= dj[i];
  }
  z = r;
  z.xor_public(d, D);

  // Round 3: echo d (it must be identical everywhere) and reveal the coin. Every
  // d is fixed before any party sees the coin.
  co_await coin_prime(P, S);
  Bytes seed;
  {
    const Bytes dd = bits_digest(d);
    std::vector<Writer> w3(n);
    for (uint32_t j = 0; j < n; ++j)
      if (others[j]) w3[j].raw(dd.data(), 32);
    coin_put(P, S, w3);
    auto in3 = co_await P.exchange(make_outbox(w3, others), others);
    auto rd3 = make_readers(in3);
    for (uint32_t j = 0; j < n; ++j)
      if (others[j] && !ct_equal(rd3[j].ptr(32), dd.data(), 32))
        fail(ErrorCode::Abort, "echo check failed (leaky AND d) with party " + std::to_string(j));
    seed = coin_take(P, S, sid, "laand", rd3);
    for (uint32_t j = 0; j < n; ++j)
      if (others[j]) rd3[j].expect_done();
  }

  // Check: sum_i (G_i ^ z-share * Delta) = (xy ^ z) * Delta must vanish, on
  // the low kLeakyCheckBits; one random combination over GF(2^lambda) covers
  // all triples.
  const auto chi = expand_blocks(derive(seed, "laand-chi"), "laand-chi", L);
  ot::Wide acc;
  for (size_t i = 0; i < L; ++i) {
    Block g;
    g.w[0] = G[i] ^ (times_delta(z, i, D).w[0] & CM);
    ot::gf_mul_acc(acc, chi[i], g);
  }
  const Block C = ot::gf_reduce(acc);

  // Bucketing, if asked: the permutation comes from the same coin, and the y
  // differences within each bucket are opened alongside the check commitment.
  BoolShares Dy;
  if (B) {
    check(L % B == 0, ErrorCode::BadArg, "leaky AND: bad bucketing");
    const size_t nb = L / B;
    idx->resize(L);
    std::iota(idx->begin(), idx->end(), size_t(0));
    Prg prg(derive(seed, "bucket-perm").data());
    for (size_t i = L - 1; i > 0; --i) std::swap((*idx)[i], (*idx)[prg.uniform(uint32_t(i + 1))]);
    Dy = BoolShares(n, me, nb * (B - 1));
    for (size_t k = 0; k < nb; ++k)
      for (uint32_t m = 1; m < B; ++m) {
        const size_t e = k * (B - 1) + (m - 1);
        Dy.set(e, y, (*idx)[k * B]);
        Dy.xor_elem(e, y, (*idx)[k * B + m]);
      }
  }

  // Round 4: commit to C (and open the bucket differences). Round 5: open C.
  uint8_t nonce[32];
  os_random(nonce, 32);
  auto commit = [&](uint32_t who, const Block& c, const uint8_t* nn) {
    Sha3_256 h;
    h.absorb_str("pqc_mpc/pre/laand-commit/").absorb(sid).absorb_u32(who).absorb(c.w, kBlockBytes).absorb(nn, 32);
    return h.digest();
  };
  std::vector<Writer> wc(n), wo(n);
  const Bytes mc = commit(me, C, nonce);
  for (uint32_t j = 0; j < n; ++j)
    if (others[j]) {
      wc[j].raw(mc.data(), 32);
      if (B) put_open(Dy, j, wc[j]);
    }
  auto inc = co_await P.exchange(make_outbox(wc, others), others);
  auto rdc = make_readers(inc);
  std::vector<Bytes> cm(n);
  for (uint32_t j = 0; j < n; ++j)
    if (others[j]) {
      const uint8_t* q = rdc[j].ptr(32);
      cm[j].assign(q, q + 32);
    }
  if (B) *dopen = take_open(Dy, S.gk, rdc, others);
  for (uint32_t j = 0; j < n; ++j)
    if (others[j]) rdc[j].expect_done();
  for (uint32_t j = 0; j < n; ++j)
    if (others[j]) {
      wo[j].raw(C.w, kBlockBytes);
      wo[j].raw(nonce, 32);
    }
  auto ino = co_await P.exchange(make_outbox(wo, others), others);
  Block sum = C;
  for (uint32_t j = 0; j < n; ++j) {
    if (!others[j]) continue;
    check(ino[j].size() == kBlockBytes + 32, ErrorCode::Format, "leaky AND: bad message");
    Block cj;
    std::memcpy(cj.w, ino[j].data(), kBlockBytes);
    if (!ct_equal(commit(j, cj, ino[j].data() + kBlockBytes).data(), cm[j].data(), 32))
      fail(ErrorCode::Abort, "leaky AND: opening does not match commitment from party " + std::to_string(j));
    sum ^= cj;
  }
  if (sum != Block()) fail(ErrorCode::Abort, "leaky AND: triple check failed");
}
}  // namespace

Task<void> leaky_triples(Protocol& P, ot::OtSetup& S, const Bytes& sid, size_t L, BoolShares& x, BoolShares& y,
                         BoolShares& z) {
  S.require_usable();
  ot::PoolScope scope(S);
  try {
    co_await leaky_triples_impl(P, S, sid, L, x, y, z);
  } catch (...) {
    S.retired = true;
    throw;
  }
}

// ------------------------------------------------------------------ bucketing

namespace {
Task<void> and_triples_impl(Protocol& P, ot::OtSetup& S, const Bytes& sid, size_t L, BoolShares& a, BoolShares& b,
                            BoolShares& c) {
  const uint32_t B = bucket_size(L);
  const size_t total = size_t(B) * L;
  check(total < (size_t(1) << 32), ErrorCode::BadArg, "and_triples: chunk too large");
  BoolShares X, Y, Z;
  std::vector<size_t> idx;
  std::vector<uint8_t> d;
  co_await leaky_triples_impl(P, S, sid, total, X, Y, Z, B, &idx, &d);
  std::vector<size_t> first(L);
  for (size_t k = 0; k < L; ++k) first[k] = idx[k * B];
  a = X.gather(first);
  b = Y.gather(first);
  c = Z.gather(first);
  for (size_t k = 0; k < L; ++k)
    for (uint32_t m = 1; m < B; ++m) {
      const size_t t = idx[k * B + m];
      a.xor_elem(k, X, t);
      c.xor_elem(k, Z, t);
      if (d[k * (B - 1) + (m - 1)]) c.xor_elem(k, X, t);
    }
}
}  // namespace

Task<void> and_triples(Protocol& P, ot::OtSetup& S, const Bytes& sid, size_t L, BoolShares& a, BoolShares& b,
                       BoolShares& c) {
  S.require_usable();
  ot::PoolScope scope(S);
  try {
    co_await and_triples_impl(P, S, sid, L, a, b, c);
  } catch (...) {
    S.retired = true;
    throw;
  }
}


// ------------------------------------------------------------------ edaBits

namespace {

// Party `owner`'s private bits as a sharing in which every other party holds 0.
BoolShares private_view(const BoolShares& sh, uint32_t owner) {
  BoolShares r(sh.n, sh.me, sh.size);
  if (sh.me == owner) {
    r.bit = sh.bit;
    for (uint32_t j = 0; j < sh.n; ++j)
      if (j != owner)
        for (size_t i = 0; i < sh.size; ++i) r.M(j, i) = sh.M(j, i);
  } else {
    for (size_t i = 0; i < sh.size; ++i) r.K(owner, i) = sh.K(owner, i);
  }
  return r;
}

std::vector<BoolShares> split(const BoolShares& sh, size_t width, size_t L) {
  std::vector<BoolShares> v;
  for (size_t k = 0; k < width; ++k) v.push_back(sh.slice(k * L, L));
  return v;
}

std::vector<BoolShares> gather_all(const std::vector<BoolShares>& bits, const std::vector<size_t>& idx) {
  std::vector<BoolShares> v;
  for (auto& b : bits) v.push_back(b.gather(idx));
  return v;
}

std::vector<BoolShares> slice_all(const std::vector<BoolShares>& bits, size_t start, size_t count) {
  std::vector<BoolShares> v;
  for (auto& b : bits) v.push_back(b.slice(start, count));
  return v;
}

struct EdaCtx {
  Protocol& P;
  ot::OtSetup& S;
  Bytes sid;
  PreprocessedRandomness work;
  size_t chunk;
  uint64_t counter = 0;
  Bytes tag(const std::string& t) { return tagged(sid, t + "/" + std::to_string(counter++)); }
};

Task<void> ensure_triples(EdaCtx& c, size_t need) {
  while (c.work.triples_available() < need) {
    // Every chunk costs the same rounds and larger ones need smaller buckets,
    // so a phase's triples come in chunks of up to c.chunk; leftovers stay in
    // the work store for the next phase.
    const size_t missing = need - c.work.triples_available();
    const size_t L = std::min(c.chunk, std::max<size_t>(missing, size_t(1) << 15));
    BoolShares a, b, t;
    co_await and_triples(c.P, c.S, c.tag("triples"), L, a, b, t);
    c.work.add_triples(std::move(a), std::move(b), std::move(t));
  }
}

// Several circuits evaluated side by side in GMW (shared rounds), then all
// outputs and the given arithmetic values opened in one more round. Output k
// of instance i of job j is at result[j][k * L_j + i].
struct EvalJob {
  const Circuit* circ;
  std::vector<BoolShares> in;
  size_t L;
};
Task<std::vector<std::vector<uint8_t>>> eval_open_multi(EdaCtx& c, std::vector<EvalJob> jobs,
                                                       const std::vector<const ArithShares*>& arith = {},
                                                       std::vector<std::vector<uint32_t>>* arith_out = nullptr) {
  size_t need = 0;
  for (auto& j : jobs) need += j.circ->and_count() * j.L;
  co_await ensure_triples(c, need);
  std::vector<GmwJob> g;
  for (auto& j : jobs) g.push_back(GmwJob{j.circ, std::move(j.in), {}, j.L, "eda"});
  auto outs = co_await gmw_eval_multi(c.P, c.work, std::move(g));
  std::vector<const BoolShares*> parts;
  for (auto& o : outs)
    for (auto& x : o) parts.push_back(&x);
  const BoolShares all = BoolShares::concat(parts);
  const auto others = c.P.everyone_else();
  std::vector<Writer> w(c.P.parties());
  for (uint32_t j = 0; j < c.P.parties(); ++j) {
    if (!others[j]) continue;
    put_open(all, j, w[j]);
    for (auto* a : arith) put_open(*a, j, w[j]);
  }
  auto in = co_await c.P.exchange(make_outbox(w, others), others);
  auto rd = make_readers(in);
  const auto vb = take_open(all, c.S.gk, rd, others);
  for (auto* a : arith) arith_out->push_back(take_open(*a, c.S.gk, rd, others));
  for (uint32_t j = 0; j < c.P.parties(); ++j)
    if (others[j]) rd[j].expect_done();
  std::vector<std::vector<uint8_t>> res;
  size_t off = 0;
  for (size_t k = 0; k < jobs.size(); ++k) {
    const size_t len = outs[k].size() * jobs[k].L;
    res.emplace_back(vb.begin() + off, vb.begin() + off + len);
    off += len;
  }
  co_return res;
}

std::vector<uint8_t> zeros(size_t L) { return std::vector<uint8_t>(L, 0); }

std::vector<BoolShares> pad_bits(EdaCtx& c, std::vector<BoolShares> v, size_t width, size_t L) {
  while (v.size() < width) v.push_back(BoolShares::from_public(c.P.parties(), c.P.party(), zeros(L), c.S.gk.delta));
  return v;
}

// Random authenticated bits for several uses from one aBit call (one set of
// rounds). Request sizes in order with add(), then call run() and take().
struct BitBank {
  std::vector<size_t> sizes;
  BoolShares all;
  std::vector<size_t> off;
  size_t add(size_t count) {
    sizes.push_back(count);
    return sizes.size() - 1;
  }
  Task<void> run(EdaCtx& c) {
    size_t total = 0;
    for (size_t s : sizes) {
      off.push_back(total);
      total += s;
    }
    all = co_await abits(c.P, c.S, c.tag("bank"), total);
  }
  BoolShares take(size_t h) const { return all.slice(off[h], sizes[h]); }
};

// One conversion of XOR-shared r (nb bits, L instances) into Z_m: open
// v = r + sum_j s_j for private masks s_j authenticated in both domains;
// <r> = v - sum_j <s_j>.
struct Conv {
  uint32_t m = 0, nb = 0;
  size_t L = 0;
  std::vector<BoolShares> rbits;
  BoolShares sh;  // mask bits, Wd * L
  std::vector<uint32_t> mine;
  ArithShares masks;
  Circuit circ;
  uint32_t Wd() const { return nb + kRhoBits; }
};

void conv_prepare(EdaCtx& c, Conv& v) {
  const uint32_t n = c.P.parties();
  const uint32_t Wd = v.Wd();
  const uint32_t outw = Wd + ot::bit_length(n);
  check(Wd <= 64, ErrorCode::BadArg, "edaBits: width too large");
  v.mine.assign(v.L, 0);
  for (size_t i = 0; i < v.L; ++i) {
    uint64_t acc = 0;
    for (int k = int(Wd) - 1; k >= 0; --k) acc = (2 * acc + v.sh.bit[size_t(k) * v.L + i]) % v.m;
    v.mine[i] = uint32_t(acc);
  }
  if (testing::faults().party == int(c.P.party()) && testing::faults().bad_mask_nbits == int(v.nb))
    for (auto& x : v.mine) x = (x + 1) % v.m;
  Builder bd;
  auto r = bd.secrets(v.nb);
  auto acc = Builder::resize(r, outw);
  for (uint32_t j = 0; j < n; ++j) acc = bd.add(acc, bd.secrets(Wd), outw);
  bd.output(acc);
  v.circ = bd.finish();
}

// Authenticates every conversion's masks (one COPE call per modulus).
Task<void> conv_auth(EdaCtx& c, std::vector<Conv*> cs) {
  std::vector<uint32_t> mods;
  for (auto* v : cs)
    if (std::find(mods.begin(), mods.end(), v->m) == mods.end()) mods.push_back(v->m);
  for (uint32_t m : mods) {
    std::vector<uint32_t> vals;
    for (auto* v : cs)
      if (v->m == m) vals.insert(vals.end(), v->mine.begin(), v->mine.end());
    ArithShares A = co_await ot::auth_inputs(c.P, c.S, m, vals);
    size_t off = 0;
    for (auto* v : cs)
      if (v->m == m) {
        v->masks = A.slice(off, v->L);
        off += v->L;
      }
  }
}

// Runs all conversions in one shared GMW evaluation; returns <r> mod m each.
Task<std::vector<ArithShares>> conv_run(EdaCtx& c, std::vector<Conv*> cs) {
  co_await conv_auth(c, cs);
  std::vector<EvalJob> jobs;
  for (auto* v : cs) {
    std::vector<BoolShares> in = v->rbits;
    for (uint32_t j = 0; j < c.P.parties(); ++j)
      for (uint32_t k = 0; k < v->Wd(); ++k) in.push_back(private_view(v->sh.slice(size_t(k) * v->L, v->L), j));
    jobs.push_back(EvalJob{&v->circ, std::move(in), v->L});
  }
  auto vb = co_await eval_open_multi(c, std::move(jobs));
  std::vector<ArithShares> out;
  const uint32_t n = c.P.parties();
  for (size_t q = 0; q < cs.size(); ++q) {
    Conv& v = *cs[q];
    const uint32_t outw = v.Wd() + ot::bit_length(n);
    std::vector<uint32_t> val(v.L);
    for (size_t i = 0; i < v.L; ++i) {
      uint64_t a = 0;
      for (int k = int(outw) - 1; k >= 0; --k) a = (2 * a + vb[q][size_t(k) * v.L + i]) % v.m;
      val[i] = uint32_t(a);
    }
    ArithShares r = v.masks;
    r.negate();
    r.add_public(val, c.S.gk.alpha(v.m));
    out.push_back(std::move(r));
  }
  co_return out;
}

// One consistency check: (a + b) mod m opened in both domains must agree.
struct Pair {
  uint32_t m;
  std::vector<BoolShares> abits, bbits;
  ArithShares sum;
  Circuit circ;
};

Pair make_pair_check(EdaCtx& c, uint32_t m, std::vector<BoolShares> abits_, const ArithShares& a,
                     std::vector<BoolShares> bbits, const ArithShares& b) {
  const uint32_t km = ot::bit_length(m - 1);
  const size_t L = a.size;
  Builder bd;
  auto x = bd.secrets(km), y = bd.secrets(km);
  auto sum = bd.add(x, y, km + 1);
  auto ge = bd.geq_const(sum, m);
  auto red = bd.mux(ge, bd.sub(sum, Builder::constant(m, km + 1), km + 1), sum);
  bd.output(Builder::resize(red, km));
  Pair p{m, pad_bits(c, std::move(abits_), km, L), pad_bits(c, std::move(bbits), km, L), a, bd.finish()};
  p.sum += b;
  return p;
}

// Runs all checks in one shared evaluation (plus one opening round).
Task<void> run_pair_checks(EdaCtx& c, std::vector<Pair>& ps) {
  std::vector<EvalJob> jobs;
  std::vector<const ArithShares*> arith;
  for (auto& p : ps) {
    std::vector<BoolShares> in = std::move(p.abits);
    for (auto& bb : p.bbits) in.push_back(std::move(bb));
    jobs.push_back(EvalJob{&p.circ, std::move(in), p.sum.size});
    arith.push_back(&p.sum);
  }
  std::vector<std::vector<uint32_t>> va;
  auto vb = co_await eval_open_multi(c, std::move(jobs), arith, &va);
  for (size_t q = 0; q < ps.size(); ++q) {
    const uint32_t km = ot::bit_length(ps[q].m - 1);
    const size_t L = ps[q].sum.size;
    for (size_t i = 0; i < L; ++i) {
      uint32_t w = 0;
      for (uint32_t k = 0; k < km; ++k) w |= uint32_t(vb[q][size_t(k) * L + i]) << k;
      if (w != va[q][i]) fail(ErrorCode::Abort, "edaBits: consistency check failed (Boolean and arithmetic values differ)");
    }
  }
}

Circuit range_circuit(uint32_t m) {
  Builder bd;
  auto r = bd.secrets(ot::bit_length(m - 1));
  bd.output(bd.NOT(bd.geq_const(r, m)));
  return bd.finish();
}

size_t draw_for(uint32_t m, size_t need) {
  const uint32_t km = ot::bit_length(m - 1);
  return size_t(double(need) * double(uint64_t(1) << km) / double(m) * 1.1) + 64;
}

// Per modulus: N full-range checkers, made as B*N candidates and verified by
// bucketing. Per small spec: random bits converted and checked against a
// checker. All moduli and specs advance together through four phases, so the
// GMW rounds are those of the deepest circuit in each phase:
//   A  range test of the full-range candidates (rejection sampling),
//   B  every conversion (checkers and small specs),
//   C  bucket checks of the checkers,
//   D  checks of the small specs against verified checkers.
// The order of C before D is kept: a small spec is only ever combined with a
// checker after the checkers passed their own bucket check.
struct ModWork {
  uint32_t m = 0, km = 0, B = 0;
  size_t N = 0, total = 0;
  size_t cand_h = 0, draw = 0;
  std::vector<BoolShares> g;  // accepted candidates' bits (total)
  Conv conv;
  ArithShares G;
  std::vector<size_t> first, rep, other;
};
struct SpecWork {
  size_t spec = 0;
  uint32_t m = 0;
  size_t off = 0;  // offset into the modulus' checkers
  bool full = false;
  size_t bits_h = 0;
  std::vector<BoolShares> x;
  Conv conv;
  ArithShares X;
};

Task<void> make_edabits_impl(Protocol& P, ot::OtSetup& S, const Bytes& sid, const std::vector<EdaSpec>& specs,
                             PreprocessedRandomness& out, size_t chunk) {
  check(chunk >= 1, ErrorCode::BadArg, "edaBits: bad chunk size");
  EdaCtx c{P, S, sid, PreprocessedRandomness(P.parties(), P.party(), S.gk), chunk};
  std::vector<ModWork> mods;
  for (auto& sp : specs) {
    check(sp.modulus >= 3 && sp.nbits >= 1 && sp.nbits <= 32, ErrorCode::BadArg, "edaBits: bad spec");
    auto it = std::find_if(mods.begin(), mods.end(), [&](const ModWork& w) { return w.m == sp.modulus; });
    if (it == mods.end()) {
      mods.push_back(ModWork{});
      mods.back().m = sp.modulus;
      it = mods.end() - 1;
    }
    it->N += sp.count;
  }
  mods.erase(std::remove_if(mods.begin(), mods.end(), [](const ModWork& w) { return w.N == 0; }), mods.end());
  std::vector<SpecWork> sw;
  for (auto& w : mods) {
    w.km = ot::bit_length(w.m - 1);
    w.B = bucket_size(w.N);
    w.total = size_t(w.B) * w.N;
    size_t off = 0;
    for (size_t k = 0; k < specs.size(); ++k) {
      const auto& sp = specs[k];
      if (sp.modulus != w.m || sp.count == 0) continue;
      SpecWork s;
      s.spec = k;
      s.m = w.m;
      s.off = off;
      s.full = (uint64_t(1) << sp.nbits) >= w.m;
      sw.push_back(std::move(s));
      off += sp.count;
    }
  }

  // All random bits of the first pass in one aBit call: candidates, the
  // checkers' masks, and each small spec's bits and masks.
  BitBank bank;
  std::vector<size_t> mask_h(mods.size()), smask_h(sw.size());
  for (size_t q = 0; q < mods.size(); ++q) {
    auto& w = mods[q];
    w.draw = draw_for(w.m, w.total);
    w.cand_h = bank.add(size_t(w.km) * w.draw);
    mask_h[q] = bank.add(size_t(w.km + kRhoBits) * w.total);
  }
  for (size_t q = 0; q < sw.size(); ++q) {
    if (sw[q].full) continue;
    const auto& sp = specs[sw[q].spec];
    sw[q].bits_h = bank.add(size_t(sp.nbits) * sp.count);
    smask_h[q] = bank.add(size_t(sp.nbits + kRhoBits) * sp.count);
  }
  co_await bank.run(c);

  // Phase A: rejection sampling of the candidates, all moduli together.
  {
    std::vector<Circuit> rc;
    for (auto& w : mods) rc.push_back(range_circuit(w.m));
    std::vector<std::vector<std::vector<BoolShares>>> parts(mods.size());
    std::vector<size_t> have(mods.size(), 0);
    std::vector<std::vector<BoolShares>> cand(mods.size());
    for (size_t q = 0; q < mods.size(); ++q) cand[q] = split(bank.take(mods[q].cand_h), mods[q].km, mods[q].draw);
    for (int attempt = 0;; ++attempt) {
      check(attempt < 32, ErrorCode::Crypto, "edaBits: rejection sampling did not converge");
      std::vector<EvalJob> jobs;
      std::vector<size_t> who;
      for (size_t q = 0; q < mods.size(); ++q)
        if (have[q] < mods[q].total) {
          jobs.push_back(EvalJob{&rc[q], cand[q], cand[q][0].size});
          who.push_back(q);
        }
      if (jobs.empty()) break;
      auto ok = co_await eval_open_multi(c, std::move(jobs));
      std::vector<size_t> again;
      for (size_t t = 0; t < who.size(); ++t) {
        const size_t q = who[t];
        const size_t need = mods[q].total - have[q], draw = cand[q][0].size;
        std::vector<size_t> idx;
        for (size_t i = 0; i < draw && idx.size() < need; ++i)
          if (ok[t][i]) idx.push_back(i);
        parts[q].push_back(gather_all(cand[q], idx));
        have[q] += idx.size();
        if (have[q] < mods[q].total) again.push_back(q);
      }
      if (again.empty()) break;
      // Rare: a modulus came up short; draw more candidates for it.
      BitBank more;
      std::vector<size_t> h(mods.size());
      for (size_t q : again) h[q] = more.add(size_t(mods[q].km) * draw_for(mods[q].m, mods[q].total - have[q]));
      co_await more.run(c);
      for (size_t q : again)
        cand[q] = split(more.take(h[q]), mods[q].km, draw_for(mods[q].m, mods[q].total - have[q]));
    }
    for (size_t q = 0; q < mods.size(); ++q) {
      auto& w = mods[q];
      for (uint32_t k = 0; k < w.km; ++k) {
        std::vector<const BoolShares*> ps;
        for (auto& p : parts[q]) ps.push_back(&p[k]);
        w.g.push_back(BoolShares::concat(ps));
      }
    }
  }

  // Phase B: every conversion in one shared evaluation.
  {
    std::vector<Conv*> cs;
    for (size_t q = 0; q < mods.size(); ++q) {
      auto& w = mods[q];
      w.conv.m = w.m;
      w.conv.nb = w.km;
      w.conv.L = w.total;
      w.conv.rbits = w.g;
      w.conv.sh = bank.take(mask_h[q]);
      conv_prepare(c, w.conv);
      cs.push_back(&w.conv);
    }
    for (size_t q = 0; q < sw.size(); ++q) {
      if (sw[q].full) continue;
      const auto& sp = specs[sw[q].spec];
      sw[q].x = split(bank.take(sw[q].bits_h), sp.nbits, sp.count);
      sw[q].conv.m = sp.modulus;
      sw[q].conv.nb = sp.nbits;
      sw[q].conv.L = sp.count;
      sw[q].conv.rbits = sw[q].x;
      sw[q].conv.sh = bank.take(smask_h[q]);
      conv_prepare(c, sw[q].conv);
      cs.push_back(&sw[q].conv);
    }
    bank = BitBank();
    auto res = co_await conv_run(c, cs);
    size_t r = 0;
    for (auto& w : mods) w.G = std::move(res[r++]);
    for (auto& s : sw)
      if (!s.full) s.X = std::move(res[r++]);
  }

  // Phase C: bucket checks of the checkers (one coin for all moduli).
  {
    const Bytes seed = co_await chained_coin(c.P, c.S, c.sid, "eda-bucket/" + std::to_string(c.counter++));
    std::vector<Pair> checks;
    for (auto& w : mods) {
      std::vector<size_t> idx(w.total);
      std::iota(idx.begin(), idx.end(), size_t(0));
      Prg prg(derive(seed, ("eda-bucket/" + std::to_string(w.m)).c_str()).data());
      for (size_t i = w.total - 1; i > 0; --i) std::swap(idx[i], idx[prg.uniform(uint32_t(i + 1))]);
      w.first.resize(w.N);
      for (size_t k = 0; k < w.N; ++k) {
        w.first[k] = idx[k * w.B];
        for (uint32_t j = 1; j < w.B; ++j) {
          w.rep.push_back(w.first[k]);
          w.other.push_back(idx[k * w.B + j]);
        }
      }
      checks.push_back(make_pair_check(c, w.m, gather_all(w.g, w.rep), w.G.gather(w.rep), gather_all(w.g, w.other),
                                       w.G.gather(w.other)));
    }
    co_await run_pair_checks(c, checks);
  }

  // Phase D: small specs against the verified checkers; then hand out.
  {
    std::vector<Pair> checks;
    for (auto& s : sw) {
      if (s.full) continue;
      const auto& w = *std::find_if(mods.begin(), mods.end(), [&](const ModWork& x) { return x.m == s.m; });
      const auto& sp = specs[s.spec];
      std::vector<size_t> sel(w.first.begin() + s.off, w.first.begin() + s.off + sp.count);
      checks.push_back(make_pair_check(c, s.m, s.x, s.X, gather_all(w.g, sel), w.G.gather(sel)));
    }
    if (!checks.empty()) co_await run_pair_checks(c, checks);
    for (auto& s : sw) {
      const auto& w = *std::find_if(mods.begin(), mods.end(), [&](const ModWork& x) { return x.m == s.m; });
      const auto& sp = specs[s.spec];
      if (s.full) {
        std::vector<size_t> sel(w.first.begin() + s.off, w.first.begin() + s.off + sp.count);
        auto bits = pad_bits(c, gather_all(w.g, sel), sp.nbits, sp.count);
        out.add_edabits(s.m, sp.nbits, w.G.gather(sel), bits);
      } else {
        out.add_edabits(s.m, sp.nbits, s.X, s.x);
      }
    }
  }
}

}  // namespace

Task<void> make_edabits(Protocol& P, ot::OtSetup& S, const Bytes& sid, const std::vector<EdaSpec>& specs,
                        PreprocessedRandomness& out, size_t chunk) {
  S.require_usable();
  ot::PoolScope scope(S);
  try {
    co_await make_edabits_impl(P, S, sid, specs, out, chunk);
  } catch (...) {
    S.retired = true;
    throw;
  }
}

// ------------------------------------------------------------------ store

PreprocessedRandomness::PreprocessedRandomness(uint32_t n, uint32_t me, GlobalKeys gk)
    : n_(n), me_(me), gk_(std::move(gk)) {}

void PreprocessedRandomness::push(std::deque<Chunk>& q, size_t& avail, std::vector<BoolShares> v) {
  const size_t sz = v[0].size;
  for (auto& x : v) check(x.size == sz, ErrorCode::BadArg, "preprocessing: chunk size mismatch");
  if (!sz) return;
  avail += sz;
  q.push_back(Chunk{std::move(v), 0});
}

// The next `count` elements, in order. A chunk used up exactly is moved out
// or freed; a request spanning chunks is concatenated.
std::vector<BoolShares> PreprocessedRandomness::take(std::deque<Chunk>& q, size_t& avail, size_t count, size_t width,
                                                     uint32_t n, uint32_t me) {
  std::vector<std::vector<BoolShares>> parts;
  size_t got = 0;
  while (got < count) {
    Chunk& c = q.front();
    const size_t left = c.v[0].size - c.off, k = std::min(left, count - got);
    if (c.off == 0 && k == left) {
      parts.push_back(std::move(c.v));
      q.pop_front();
    } else {
      std::vector<BoolShares> p;
      for (auto& x : c.v) p.push_back(x.slice(c.off, k));
      parts.push_back(std::move(p));
      c.off += k;
      if (c.off == c.v[0].size) q.pop_front();
    }
    got += k;
  }
  avail -= count;
  if (parts.size() == 1) return std::move(parts[0]);
  std::vector<BoolShares> out;
  for (size_t w = 0; w < width; ++w) {
    if (parts.empty()) {
      out.emplace_back(n, me, 0);
      continue;
    }
    std::vector<const BoolShares*> ps;
    for (auto& p : parts) ps.push_back(&p[w]);
    out.push_back(BoolShares::concat(ps));
    for (auto& p : parts) p[w] = BoolShares();
  }
  return out;
}

BoolShares PreprocessedRandomness::random_bits(const std::string& label, size_t count) {
  if (bits_available() < count)
    fail(ErrorCode::State, "preprocessing: out of random bits for '" + label + "' (need " + std::to_string(count) +
                               ", have " + std::to_string(bits_available()) + ")");
  return std::move(take(bits_, bits_avail_, count, 1, n_, me_)[0]);
}

void PreprocessedRandomness::and_triples(const std::string& label, size_t count, BoolShares& a, BoolShares& b,
                                         BoolShares& c) {
  if (triples_available() < count)
    fail(ErrorCode::State, "preprocessing: out of AND triples for '" + label + "' (need " + std::to_string(count) +
                               ", have " + std::to_string(triples_available()) + ")");
  auto t = take(tri_, tri_avail_, count, 3, n_, me_);
  a = std::move(t[0]);
  b = std::move(t[1]);
  c = std::move(t[2]);
}

PreprocessedRandomness::EdaPool* PreprocessedRandomness::pool(uint32_t modulus, uint32_t nbits) {
  for (auto& p : eda_)
    if (p.modulus == modulus && p.nbits == nbits) return &p;
  return nullptr;
}

size_t PreprocessedRandomness::edabits_available(uint32_t modulus, uint32_t nbits) const {
  for (auto& p : eda_)
    if (p.modulus == modulus && p.nbits == nbits) return p.value.size - p.off;
  return 0;
}

void PreprocessedRandomness::add_edabits(uint32_t modulus, uint32_t nbits, const ArithShares& v,
                                         const std::vector<BoolShares>& bits) {
  check(bits.size() == nbits && v.mod == modulus, ErrorCode::BadArg, "preprocessing: edaBit shape mismatch");
  for (auto& b : bits) check(b.size == v.size, ErrorCode::BadArg, "preprocessing: edaBit size mismatch");
  EdaPool* p = pool(modulus, nbits);
  if (!p) {
    eda_.push_back(EdaPool{modulus, nbits, v, bits, 0});
    return;
  }
  p->value.append(v);
  for (uint32_t k = 0; k < nbits; ++k) p->bits[k].append(bits[k]);
}

void PreprocessedRandomness::edabits(const std::string& label, uint32_t modulus, uint32_t nbits, size_t count,
                                     ArithShares& value, std::vector<BoolShares>& bits) {
  if (EdaPool* p = pool(modulus, nbits)) {
    const size_t avail = p->value.size - p->off;
    if (avail < count)
      fail(ErrorCode::State, "preprocessing: out of edaBits (mod " + std::to_string(modulus) + ", " +
                                 std::to_string(nbits) + " bits) for '" + label + "' (need " + std::to_string(count) +
                                 ", have " + std::to_string(avail) + ")");
    value = p->value.slice(p->off, count);
    bits = slice_all(p->bits, p->off, count);
    p->off += count;
    return;
  }
  if (!fallback_)
    fail(ErrorCode::State, "preprocessing: edaBits ('" + label +
                               "', mod " + std::to_string(modulus) + ", " + std::to_string(nbits) +
                               " bits) were not preprocessed and no fallback provider is set");
  fallback_->edabits(label, modulus, nbits, count, value, bits);
}

void PreprocessedRandomness::add_bits(BoolShares b) {
  check(b.n == n_ && b.me == me_, ErrorCode::BadArg, "preprocessing: share parties mismatch");
  std::vector<BoolShares> v;
  v.push_back(std::move(b));
  push(bits_, bits_avail_, std::move(v));
}

void PreprocessedRandomness::add_triples(BoolShares a, BoolShares b, BoolShares c) {
  check(a.size == b.size && b.size == c.size, ErrorCode::BadArg, "preprocessing: triple size mismatch");
  for (const BoolShares* x : {&a, &b, &c})
    check(x->n == n_ && x->me == me_, ErrorCode::BadArg, "preprocessing: share parties mismatch");
  std::vector<BoolShares> v;
  v.push_back(std::move(a));
  v.push_back(std::move(b));
  v.push_back(std::move(c));
  push(tri_, tri_avail_, std::move(v));
}

Bytes PreprocessedRandomness::serialize() const {
  Writer w;
  w.raw("PQPR", 4);
  w.u32(2);
  w.u32(n_);
  w.u32(me_);
  gk_.serialize(w);
  // Same layout as one chunk per kind: the remaining elements, concatenated.
  auto remaining = [&](const std::deque<Chunk>& q, size_t w_) {
    std::vector<BoolShares> parts;
    for (auto& c : q) parts.push_back(c.v[w_].slice(c.off, c.v[w_].size - c.off));
    std::vector<const BoolShares*> ps;
    for (auto& p : parts) ps.push_back(&p);
    return ps.empty() ? BoolShares(n_, me_, 0) : BoolShares::concat(ps);
  };
  remaining(bits_, 0).serialize(w);
  for (size_t k = 0; k < 3; ++k) remaining(tri_, k).serialize(w);
  w.u32(uint32_t(eda_.size()));
  for (auto& p : eda_) {
    const size_t avail = p.value.size - p.off;
    w.u32(p.modulus);
    w.u32(p.nbits);
    p.value.slice(p.off, avail).serialize(w);
    for (auto& b : p.bits) b.slice(p.off, avail).serialize(w);
  }
  return w.take();
}

std::shared_ptr<PreprocessedRandomness> PreprocessedRandomness::deserialize(const Bytes& b) {
  Reader r(b);
  check(std::memcmp(r.ptr(4), "PQPR", 4) == 0, ErrorCode::Format, "preprocessing: bad magic");
  check(r.u32() == 2, ErrorCode::Format, "preprocessing: unsupported version");
  const uint32_t n = r.u32(), me = r.u32();
  check(n >= 2 && me < n, ErrorCode::Format, "preprocessing: bad party indices");
  auto s = std::make_shared<PreprocessedRandomness>(n, me, GlobalKeys::deserialize(r));
  BoolShares rb = BoolShares::deserialize(r);
  BoolShares ta = BoolShares::deserialize(r), tb = BoolShares::deserialize(r), tc = BoolShares::deserialize(r);
  for (const BoolShares* x : {&rb, &ta, &tb, &tc})
    check(x->n == n && x->me == me, ErrorCode::Format, "preprocessing: share parties mismatch");
  check(ta.size == tb.size && tb.size == tc.size, ErrorCode::Format, "preprocessing: triple sizes");
  s->add_bits(std::move(rb));
  s->add_triples(std::move(ta), std::move(tb), std::move(tc));
  const uint32_t np = r.u32();
  check(np <= 64, ErrorCode::Format, "preprocessing: too many edaBit pools");
  for (uint32_t k = 0; k < np; ++k) {
    const uint32_t m = r.u32(), nb = r.u32();
    check(m >= 3 && nb >= 1 && nb <= 32, ErrorCode::Format, "preprocessing: bad edaBit pool");
    ArithShares v = ArithShares::deserialize(r);
    std::vector<BoolShares> bits;
    for (uint32_t k2 = 0; k2 < nb; ++k2) bits.push_back(BoolShares::deserialize(r));
    check(v.n == n && v.me == me && v.mod == m && v.theta == s->gk_.alpha(m).size(), ErrorCode::Format,
          "preprocessing: edaBit pool parameters");
    for (auto& bb : bits)
      check(bb.n == n && bb.me == me && bb.size == v.size, ErrorCode::Format, "preprocessing: edaBit bits");
    s->add_edabits(m, nb, v, bits);
  }
  r.expect_done();
  return s;
}

// ------------------------------------------------------------------ recorder

BoolShares UsageRecorder::random_bits(const std::string& label, size_t count) {
  used_.bits += count;
  return in_->random_bits(label, count);
}

void UsageRecorder::and_triples(const std::string& label, size_t count, BoolShares& a, BoolShares& b, BoolShares& c) {
  used_.triples += count;
  in_->and_triples(label, count, a, b, c);
}

void UsageRecorder::edabits(const std::string& label, uint32_t modulus, uint32_t nbits, size_t count,
                            ArithShares& value, std::vector<BoolShares>& bits) {
  bool found = false;
  for (auto& e : used_.edabits)
    if (e.modulus == modulus && e.nbits == nbits) {
      e.count += count;
      found = true;
    }
  if (!found) used_.edabits.push_back({modulus, nbits, count});
  in_->edabits(label, modulus, nbits, count, value, bits);
}

Request UsageRecorder::request(double margin) const {
  Request r = used_;
  auto scale = [&](size_t v, size_t slack) { return v ? size_t(std::ceil(double(v) * margin)) + slack : 0; };
  r.bits = scale(r.bits, 64);
  r.triples = scale(r.triples, 1024);
  for (auto& e : r.edabits) e.count = scale(e.count, 64);
  return r;
}

// ------------------------------------------------------------------ protocols

SetupProtocol::SetupProtocol(uint32_t n, uint32_t me, std::vector<uint32_t> moduli)
    : Protocol(n, me, kSetupCode), moduli_(std::move(moduli)) {}

std::shared_ptr<ot::OtSetup> SetupProtocol::setup() const {
  check(finished() && setup_, ErrorCode::State, "setup: protocol not finished");
  return setup_;
}

Task<void> SetupProtocol::body() { setup_ = co_await ot::base_ot_setup(*this, moduli_); }

PreprocessProtocol::PreprocessProtocol(std::shared_ptr<ot::OtSetup> setup, Request request)
    : Protocol(setup->n, setup->me, kPreprocessCode), setup_(std::move(setup)), req_(std::move(request)) {
  check(req_.chunk >= 1, ErrorCode::BadArg, "preprocess: chunk must be positive");
  setup_->require_usable();
}

PreprocessProtocol::PreprocessProtocol(std::shared_ptr<ot::OtSetup> setup, size_t bits, size_t triples, size_t chunk)
    : PreprocessProtocol(std::move(setup), Request{bits, triples, {}, chunk}) {}

std::shared_ptr<PreprocessedRandomness> PreprocessProtocol::result() const {
  check(finished() && out_, ErrorCode::State, "preprocess: protocol not finished");
  return out_;
}

Task<void> PreprocessProtocol::body() {
  setup_->require_usable();
  ot::PoolScope scope(*setup_);
  try {
    const Bytes sid = co_await agree_session_id(*this, "preprocess");
    auto out = std::make_shared<PreprocessedRandomness>(parties(), party(), setup_->gk);
    if (req_.bits) out->add_bits(co_await abits(*this, *setup_, tagged(sid, "bits"), req_.bits));
    size_t remaining = req_.triples;
    for (uint64_t k = 0; remaining; ++k) {
      const size_t L = std::min(req_.chunk, remaining);
      BoolShares a, b, c;
      co_await and_triples(*this, *setup_, tagged(sid, "triples/" + std::to_string(k)), L, a, b, c);
      out->add_triples(std::move(a), std::move(b), std::move(c));
      remaining -= L;
    }
    if (!req_.edabits.empty()) co_await make_edabits(*this, *setup_, tagged(sid, "edabits"), req_.edabits, *out, req_.chunk);
    out_ = std::move(out);
  } catch (...) {
    // Material from a failed run is discarded and the setup is not used again.
    setup_->retired = true;
    throw;
  }
}

}  // namespace pqc_mpc::pre
