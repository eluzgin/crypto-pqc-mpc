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
  co_await ot::cot_all(P, S, x, sh);

  // Consistency: open rho random combinations, each masked by one extra bit,
  // and compare the opened values across parties.
  const Bytes seed = co_await coin_toss(P, sid, "abits/" + call);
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
  co_return sh.slice(0, count);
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
Task<void> leaky_triples_impl(Protocol& P, ot::OtSetup& S, const Bytes& sid, size_t L, BoolShares& x, BoolShares& y,
                              BoolShares& z) {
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
  co_await echo_check(P, bits_digest(d), "leaky AND d");

  // Check: sum_i (G_i ^ z-share * Delta) = (xy ^ z) * Delta must vanish, on
  // the low kLeakyCheckBits; one random combination over GF(2^lambda) covers
  // all triples.
  const Bytes seed = co_await coin_toss(P, sid, "laand-chi");
  const auto chi = expand_blocks(seed, "laand-chi", L);
  ot::Wide acc;
  for (size_t i = 0; i < L; ++i) {
    Block g;
    g.w[0] = G[i] ^ (times_delta(z, i, D).w[0] & CM);
    ot::gf_mul_acc(acc, chi[i], g);
  }
  const Block C = ot::gf_reduce(acc);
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
    if (others[j]) wc[j].raw(mc.data(), 32);
  auto inc = co_await P.exchange(make_outbox(wc, others), others);
  for (uint32_t j = 0; j < n; ++j)
    if (others[j]) {
      wo[j].raw(C.w, kBlockBytes);
      wo[j].raw(nonce, 32);
    }
  auto ino = co_await P.exchange(make_outbox(wo, others), others);
  Block sum = C;
  for (uint32_t j = 0; j < n; ++j) {
    if (!others[j]) continue;
    check(inc[j].size() == 32 && ino[j].size() == kBlockBytes + 32, ErrorCode::Format, "leaky AND: bad message");
    Block cj;
    std::memcpy(cj.w, ino[j].data(), kBlockBytes);
    if (!ct_equal(commit(j, cj, ino[j].data() + kBlockBytes).data(), inc[j].data(), 32))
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
  const uint32_t n = P.parties(), me = P.party();
  const uint32_t B = bucket_size(L);
  const size_t total = size_t(B) * L;
  check(total < (size_t(1) << 32), ErrorCode::BadArg, "and_triples: chunk too large");
  BoolShares X, Y, Z;
  co_await leaky_triples(P, S, sid, total, X, Y, Z);

  const Bytes seed = co_await coin_toss(P, sid, "bucket-perm");
  std::vector<size_t> idx(total);
  std::iota(idx.begin(), idx.end(), size_t(0));
  Prg prg(seed.data());
  for (size_t i = total - 1; i > 0; --i) std::swap(idx[i], idx[prg.uniform(uint32_t(i + 1))]);

  BoolShares Dy(n, me, L * (B - 1));
  std::vector<size_t> first(L);
  for (size_t k = 0; k < L; ++k) {
    first[k] = idx[k * B];
    for (uint32_t m = 1; m < B; ++m) {
      const size_t e = k * (B - 1) + (m - 1);
      Dy.set(e, Y, first[k]);
      Dy.xor_elem(e, Y, idx[k * B + m]);
    }
  }
  const auto d = co_await open_to_all(P, S.gk, Dy);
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
  uint64_t counter = 0;
  Bytes tag(const std::string& t) { return tagged(sid, t + "/" + std::to_string(counter++)); }
};

Task<void> ensure_triples(EdaCtx& c, size_t need) {
  while (c.work.triples_available() < need) {
    // Larger batches need smaller buckets; leftovers stay in the work store.
    size_t L = std::min<size_t>(need - c.work.triples_available(), size_t(1) << 17);
    L = std::max<size_t>(L, size_t(1) << 15);
    BoolShares a, b, t;
    co_await and_triples(c.P, c.S, c.tag("triples"), L, a, b, t);
    c.work.add_triples(a, b, t);
  }
}

Task<std::vector<BoolShares>> random_xor_bits(EdaCtx& c, size_t width, size_t L) {
  BoolShares sh = co_await abits(c.P, c.S, c.tag("rbits"), width * L);
  co_return split(sh, width, L);
}

// Evaluates `circ` on L instances in GMW and opens all outputs (output k of
// instance i at k*L + i).
Task<std::vector<uint8_t>> eval_open(EdaCtx& c, const Circuit& circ, std::vector<BoolShares> in, size_t L) {
  co_await ensure_triples(c, circ.and_count() * L);
  auto outs = co_await gmw_eval(c.P, c.work, "eda", circ, std::move(in), {}, L);
  std::vector<const BoolShares*> parts;
  for (auto& o : outs) parts.push_back(&o);
  co_return co_await open_to_all(c.P, c.S.gk, BoolShares::concat(parts));
}

std::vector<uint8_t> zeros(size_t L) { return std::vector<uint8_t>(L, 0); }

std::vector<BoolShares> pad_bits(EdaCtx& c, std::vector<BoolShares> v, size_t width, size_t L) {
  while (v.size() < width) v.push_back(BoolShares::from_public(c.P.parties(), c.P.party(), zeros(L), c.S.gk.delta));
  return v;
}

// Uniform values in [0, m) as XOR-shared bits (rejection sampling in GMW;
// only the accept bits are opened).
Task<std::vector<BoolShares>> full_range_bits(EdaCtx& c, uint32_t m, size_t count) {
  const uint32_t km = ot::bit_length(m - 1);
  Builder bd;
  auto r = bd.secrets(km);
  bd.output(bd.NOT(bd.geq_const(r, m)));
  const Circuit circ = bd.finish();
  std::vector<std::vector<BoolShares>> parts;
  size_t have = 0;
  for (int attempt = 0; have < count; ++attempt) {
    check(attempt < 32, ErrorCode::Crypto, "edaBits: rejection sampling did not converge");
    const size_t need = count - have;
    const size_t draw = size_t(double(need) * double(uint64_t(1) << km) / double(m) * 1.1) + 64;
    auto rb = co_await random_xor_bits(c, km, draw);
    auto ok = co_await eval_open(c, circ, rb, draw);
    std::vector<size_t> idx;
    for (size_t i = 0; i < draw && idx.size() < need; ++i)
      if (ok[i]) idx.push_back(i);
    parts.push_back(gather_all(rb, idx));
    have += idx.size();
  }
  std::vector<BoolShares> out;
  for (uint32_t k = 0; k < km; ++k) {
    std::vector<const BoolShares*> ps;
    for (auto& p : parts) ps.push_back(&p[k]);
    out.push_back(BoolShares::concat(ps));
  }
  co_return out;
}

// Moves XOR-shared r (nb bits, L instances) into Z_m: open v = r + sum_j s_j
// for private masks s_j authenticated in both domains; <r> = v - sum_j <s_j>.
Task<ArithShares> convert(EdaCtx& c, uint32_t m, uint32_t nb, const std::vector<BoolShares>& rbits, size_t L) {
  const uint32_t n = c.P.parties();
  const uint32_t Wd = nb + kRhoBits;
  const uint32_t outw = Wd + ot::bit_length(n);
  check(Wd <= 64, ErrorCode::BadArg, "edaBits: width too large");
  BoolShares sh = co_await abits(c.P, c.S, c.tag("masks"), size_t(Wd) * L);
  std::vector<uint32_t> mine(L);
  for (size_t i = 0; i < L; ++i) {
    uint64_t acc = 0;
    for (int k = int(Wd) - 1; k >= 0; --k) acc = (2 * acc + sh.bit[size_t(k) * L + i]) % m;
    mine[i] = uint32_t(acc);
  }
  if (testing::faults().party == int(c.P.party()) && testing::faults().bad_mask_nbits == int(nb))
    for (auto& x : mine) x = (x + 1) % m;
  ArithShares masks = co_await ot::auth_inputs(c.P, c.S, m, mine);

  Builder bd;
  auto r = bd.secrets(nb);
  auto acc = Builder::resize(r, outw);
  for (uint32_t j = 0; j < n; ++j) acc = bd.add(acc, bd.secrets(Wd), outw);
  bd.output(acc);
  const Circuit circ = bd.finish();
  std::vector<BoolShares> in = rbits;
  for (uint32_t j = 0; j < n; ++j)
    for (uint32_t k = 0; k < Wd; ++k) in.push_back(private_view(sh.slice(size_t(k) * L, L), j));
  auto vb = co_await eval_open(c, circ, std::move(in), L);
  std::vector<uint32_t> v(L);
  for (size_t i = 0; i < L; ++i) {
    uint64_t a = 0;
    for (int k = int(outw) - 1; k >= 0; --k) a = (2 * a + vb[size_t(k) * L + i]) % m;
    v[i] = uint32_t(a);
  }
  masks.negate();
  masks.add_public(v, c.S.gk.alpha(m));
  co_return masks;
}

// Opens (a + b) mod m in both domains and aborts on any mismatch.
Task<void> check_pairs(EdaCtx& c, uint32_t m, std::vector<BoolShares> abits_, const ArithShares& a,
                       std::vector<BoolShares> bbits, const ArithShares& b) {
  const uint32_t km = ot::bit_length(m - 1);
  const size_t L = a.size;
  Builder bd;
  auto x = bd.secrets(km), y = bd.secrets(km);
  auto sum = bd.add(x, y, km + 1);
  auto ge = bd.geq_const(sum, m);
  auto red = bd.mux(ge, bd.sub(sum, Builder::constant(m, km + 1), km + 1), sum);
  bd.output(Builder::resize(red, km));
  const Circuit circ = bd.finish();
  std::vector<BoolShares> in = pad_bits(c, std::move(abits_), km, L);
  for (auto& bb : pad_bits(c, std::move(bbits), km, L)) in.push_back(std::move(bb));
  auto vb = co_await eval_open(c, circ, std::move(in), L);
  ArithShares s = a;
  s += b;
  auto va = co_await open_to_all(c.P, c.S.gk, s);
  for (size_t i = 0; i < L; ++i) {
    uint32_t w = 0;
    for (uint32_t k = 0; k < km; ++k) w |= uint32_t(vb[size_t(k) * L + i]) << k;
    if (w != va[i]) fail(ErrorCode::Abort, "edaBits: consistency check failed (Boolean and arithmetic values differ)");
  }
}

// N full-range edaBits mod m, verified by bucketing.
Task<void> verified_checkers(EdaCtx& c, uint32_t m, size_t N, std::vector<BoolShares>& bits, ArithShares& value) {
  const uint32_t km = ot::bit_length(m - 1);
  const uint32_t B = bucket_size(N);
  const size_t total = size_t(B) * N;
  auto g = co_await full_range_bits(c, m, total);
  ArithShares G = co_await convert(c, m, km, g, total);
  const Bytes seed = co_await coin_toss(c.P, c.sid, "eda-bucket/" + std::to_string(c.counter++));
  std::vector<size_t> idx(total);
  std::iota(idx.begin(), idx.end(), size_t(0));
  Prg prg(seed.data());
  for (size_t i = total - 1; i > 0; --i) std::swap(idx[i], idx[prg.uniform(uint32_t(i + 1))]);
  std::vector<size_t> first(N), rep, other;
  for (size_t k = 0; k < N; ++k) {
    first[k] = idx[k * B];
    for (uint32_t j = 1; j < B; ++j) {
      rep.push_back(first[k]);
      other.push_back(idx[k * B + j]);
    }
  }
  co_await check_pairs(c, m, gather_all(g, rep), G.gather(rep), gather_all(g, other), G.gather(other));
  bits = gather_all(g, first);
  value = G.gather(first);
}

Task<void> make_edabits_impl(Protocol& P, ot::OtSetup& S, const Bytes& sid, const std::vector<EdaSpec>& specs,
                             PreprocessedRandomness& out) {
  EdaCtx c{P, S, sid, PreprocessedRandomness(P.parties(), P.party(), S.gk)};
  std::vector<uint32_t> moduli;
  for (auto& sp : specs) {
    check(sp.modulus >= 3 && sp.nbits >= 1 && sp.nbits <= 32, ErrorCode::BadArg, "edaBits: bad spec");
    if (std::find(moduli.begin(), moduli.end(), sp.modulus) == moduli.end()) moduli.push_back(sp.modulus);
  }
  for (uint32_t m : moduli) {
    const uint32_t km = ot::bit_length(m - 1);
    auto is_full = [&](const EdaSpec& sp) { return (uint64_t(1) << sp.nbits) >= m; };
    size_t N = 0;
    for (auto& sp : specs)
      if (sp.modulus == m) N += sp.count;
    if (N == 0) continue;
    std::vector<BoolShares> cb;
    ArithShares cv;
    co_await verified_checkers(c, m, N, cb, cv);
    size_t off = 0;
    for (auto& sp : specs) {
      if (sp.modulus != m || sp.count == 0) continue;
      if (is_full(sp)) {
        auto bits = pad_bits(c, slice_all(cb, off, sp.count), sp.nbits, sp.count);
        out.add_edabits(m, sp.nbits, cv.slice(off, sp.count), bits);
      } else {
        auto x = co_await random_xor_bits(c, sp.nbits, sp.count);
        ArithShares X = co_await convert(c, m, sp.nbits, x, sp.count);
        co_await check_pairs(c, m, x, X, slice_all(cb, off, sp.count), cv.slice(off, sp.count));
        out.add_edabits(m, sp.nbits, X, x);
      }
      off += sp.count;
    }
    (void)km;
  }
}

}  // namespace

Task<void> make_edabits(Protocol& P, ot::OtSetup& S, const Bytes& sid, const std::vector<EdaSpec>& specs,
                        PreprocessedRandomness& out) {
  S.require_usable();
  ot::PoolScope scope(S);
  try {
    co_await make_edabits_impl(P, S, sid, specs, out);
  } catch (...) {
    S.retired = true;
    throw;
  }
}

// ------------------------------------------------------------------ store

PreprocessedRandomness::PreprocessedRandomness(uint32_t n, uint32_t me, GlobalKeys gk)
    : n_(n), me_(me), gk_(std::move(gk)), bits_(n, me, 0), ta_(n, me, 0), tb_(n, me, 0), tc_(n, me, 0) {}

BoolShares PreprocessedRandomness::random_bits(const std::string& label, size_t count) {
  if (bits_available() < count)
    fail(ErrorCode::State, "preprocessing: out of random bits for '" + label + "' (need " + std::to_string(count) +
                               ", have " + std::to_string(bits_available()) + ")");
  BoolShares r = bits_.slice(bits_off_, count);
  bits_off_ += count;
  return r;
}

void PreprocessedRandomness::and_triples(const std::string& label, size_t count, BoolShares& a, BoolShares& b,
                                         BoolShares& c) {
  if (triples_available() < count)
    fail(ErrorCode::State, "preprocessing: out of AND triples for '" + label + "' (need " + std::to_string(count) +
                               ", have " + std::to_string(triples_available()) + ")");
  a = ta_.slice(tri_off_, count);
  b = tb_.slice(tri_off_, count);
  c = tc_.slice(tri_off_, count);
  tri_off_ += count;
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

void PreprocessedRandomness::add_bits(const BoolShares& b) { bits_.append(b); }

void PreprocessedRandomness::add_triples(const BoolShares& a, const BoolShares& b, const BoolShares& c) {
  check(a.size == b.size && b.size == c.size, ErrorCode::BadArg, "preprocessing: triple size mismatch");
  ta_.append(a);
  tb_.append(b);
  tc_.append(c);
}

Bytes PreprocessedRandomness::serialize() const {
  Writer w;
  w.raw("PQPR", 4);
  w.u32(2);
  w.u32(n_);
  w.u32(me_);
  gk_.serialize(w);
  bits_.slice(bits_off_, bits_available()).serialize(w);
  ta_.slice(tri_off_, triples_available()).serialize(w);
  tb_.slice(tri_off_, triples_available()).serialize(w);
  tc_.slice(tri_off_, triples_available()).serialize(w);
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
  s->bits_ = BoolShares::deserialize(r);
  s->ta_ = BoolShares::deserialize(r);
  s->tb_ = BoolShares::deserialize(r);
  s->tc_ = BoolShares::deserialize(r);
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
  for (const BoolShares* x : {&s->bits_, &s->ta_, &s->tb_, &s->tc_})
    check(x->n == n && x->me == me, ErrorCode::Format, "preprocessing: share parties mismatch");
  check(s->ta_.size == s->tb_.size && s->tb_.size == s->tc_.size, ErrorCode::Format, "preprocessing: triple sizes");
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
      out->add_triples(a, b, c);
      remaining -= L;
    }
    if (!req_.edabits.empty()) co_await make_edabits(*this, *setup_, tagged(sid, "edabits"), req_.edabits, *out);
    out_ = std::move(out);
  } catch (...) {
    // Material from a failed run is discarded and the setup is not used again.
    setup_->retired = true;
    throw;
  }
}

}  // namespace pqc_mpc::pre
