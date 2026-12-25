#include "pqc_mpc/silent_ot.h"

#include <algorithm>

#include "pqc_mpc/keccak.h"
#include "pqc_mpc/parallel.h"
#include "pqc_mpc/random.h"

namespace pqc_mpc::ot {

namespace testing {
SilentFaults& silent_faults() {
  static SilentFaults f;
  return f;
}
}  // namespace testing

void LpnParams::validate() const {
  check(log_bin >= 1 && log_bin <= 24 && log_n >= log_bin && log_n >= 10 && log_n <= 28 && k >= 1 && d >= 1 &&
            d <= 16 && 2 * cost() <= n(),
        ErrorCode::BadArg, "silent ot: bad LPN parameters");
}

CotPool::CotPool(uint32_t n, uint32_t) : peer(n) {}

PoolScope::PoolScope(OtSetup& S) : s_(S), own_(!S.pool) {
  if (own_) s_.pool = std::make_shared<CotPool>(S.n, S.me);
}
PoolScope::~PoolScope() {
  if (own_) s_.pool.reset();
}

namespace {

constexpr size_t W = kBlockWords;

struct GgmKey {
  uint64_t k[2];
};

// Per-direction keys: everything hashed for the OTs from `sender` to
// `receiver` in this run is bound to the run key and to the two identities.
Bytes pair_sid(const Bytes& key, uint32_t sender, uint32_t receiver) {
  Writer w;
  w.raw(key.data(), key.size());
  w.u32(sender);
  w.u32(receiver);
  return w.take();
}

GgmKey ggm_key(const Bytes& key, uint32_t sender, uint32_t receiver) {
  Sha3_256 h;
  h.absorb_str("pqc_mpc/silent/ggm/").absorb(pair_sid(key, sender, receiver));
  const Bytes d = h.digest();
  GgmKey g;
  std::memcpy(g.k, d.data(), 16);
  return g;
}

// Length-doubling PRG: one Keccak-p[1600, 12] call per node, salted with the
// run key and the tree number so that seeds of different trees never meet.
inline void ggm_expand(const GgmKey& key, uint64_t tree, const Block& node, Block& c0, Block& c1) {
  uint64_t st[25] = {};
  for (size_t i = 0; i < W; ++i) st[i] = node.w[i];
  st[W] = key.k[0];
  st[W + 1] = key.k[1];
  st[W + 2] = tree;
  st[W + 3] = uint64_t(0x4d4747) | (uint64_t(0x1F) << 32);
  st[20] ^= uint64_t(0x80) << 56;
  keccak_p1600(st, 12);
  for (size_t i = 0; i < W; ++i) {
    c0.w[i] = st[i];
    c1.w[i] = st[W + i];
  }
}

// Sender: expands `seed` in place into 2^l leaves; sums[2*lvl + b] is the XOR
// of the nodes with last index bit b on level lvl + 1.
void ggm_sender(const GgmKey& key, uint64_t tree, const Block& seed, unsigned l, Block* leaves, Block* sums) {
  leaves[0] = seed;
  for (unsigned lvl = 0; lvl < l; ++lvl) {
    Block s0, s1;
    for (size_t i = size_t(1) << lvl; i-- > 0;) {
      Block a, b;
      ggm_expand(key, tree, leaves[i], a, b);
      leaves[2 * i] = a;
      leaves[2 * i + 1] = b;
      s0 ^= a;
      s1 ^= b;
    }
    sums[2 * lvl] = s0;
    sums[2 * lvl + 1] = s1;
  }
}

// Receiver: got[lvl] is the XOR of the level-(lvl+1) nodes whose last index
// bit is the complement of alpha's bit there. Fills every leaf except alpha
// (left zero).
void ggm_receiver(const GgmKey& key, uint64_t tree, unsigned l, uint32_t alpha, const Block* got, Block* leaves) {
  leaves[0] = Block();
  for (unsigned lvl = 0; lvl < l; ++lvl) {
    const size_t cnt = size_t(1) << lvl;
    const size_t p = size_t(alpha) >> (l - lvl);  // unknown node on this level
    for (size_t i = cnt; i-- > 0;) {
      if (i == p) {
        leaves[2 * i] = Block();
        leaves[2 * i + 1] = Block();
        continue;
      }
      Block a, b;
      ggm_expand(key, tree, leaves[i], a, b);
      leaves[2 * i] = a;
      leaves[2 * i + 1] = b;
    }
    const size_t sib = (size_t(alpha) >> (l - 1 - lvl)) ^ 1;
    Block x = got[lvl];
    for (size_t i = sib & 1; i < 2 * cnt; i += 2) x ^= leaves[i];  // leaves[sib] is still zero
    leaves[sib] = x;
  }
}

void chi_for_tree(const uint8_t seed[32], uint64_t tree, Block* out, size_t count) {
  TurboShake128 x;
  x.absorb_str("pqc_mpc/silent/chi/").absorb(seed, 32).absorb(&tree, 8);
  x.squeeze(out, count * kBlockBytes);
}

Bytes check_digest(const Bytes& key, uint32_t sender, uint32_t receiver, uint64_t inst, const Block& v) {
  Sha3_256 h;
  h.absorb_str("pqc_mpc/silent/check/").absorb(pair_sid(key, sender, receiver)).absorb(&inst, 8).absorb(v.w, kBlockBytes);
  return h.digest();
}

inline Block unit(size_t c) {
  Block b;
  b.w[c / 64] = uint64_t(1) << (c % 64);
  return b;
}

inline void wide_xor(Wide& a, const Wide& b) {
  for (size_t i = 0; i < 2 * W; ++i) a.w[i] ^= b.w[i];
}

void append(CotPool& pool, uint32_t j, std::vector<Block>& K, std::vector<Block>& M, std::vector<uint8_t>& x) {
  auto& pp = pool.peer[j];
  pp.K.erase(pp.K.begin(), pp.K.begin() + std::ptrdiff_t(pool.pos));
  pp.M.erase(pp.M.begin(), pp.M.begin() + std::ptrdiff_t(pool.pos));
  pp.x.erase(pp.x.begin(), pp.x.begin() + std::ptrdiff_t(pool.pos));
  pp.K.insert(pp.K.end(), K.begin(), K.end());
  pp.M.insert(pp.M.end(), M.begin(), M.end());
  pp.x.insert(pp.x.end(), x.begin(), x.end());
  std::vector<Block>().swap(K);
  std::vector<Block>().swap(M);
  std::vector<uint8_t>().swap(x);
}

// Runs c LPN instances with every peer, in both directions (4 rounds).
Task<void> run_instances(Protocol& P, OtSetup& S, CotPool& pool, size_t c) {
  const uint32_t n = P.parties(), me = P.party();
  const LpnParams prm = S.lpn;
  const unsigned l = prm.log_bin;
  const size_t leaves = size_t(1) << l, h = prm.trees(), N = prm.n(), k = prm.k, cost = prm.cost();
  const size_t T = c * h, rows = c * N;
  check(pool.available() >= c * cost, ErrorCode::State, "silent ot: pool underflow");
  const size_t base = pool.pos;
  const uint64_t inst0 = pool.instances;
  pool.instances += c;
  S.silent_instances += c;
  const auto others = P.everyone_else();
  const Block D = S.gk.delta;
  const Bytes key = pool.key;
  Prg prg;
  // Layout of the consumed entries of instance q: k code inputs, then
  // log_bin OTs per tree, then lambda for the check.
  auto tree_ot = [&](size_t q, size_t tau, unsigned lvl) { return base + q * cost + k + tau * l + lvl; };
  auto check_ot = [&](size_t cc) { return base + k + h * l + cc; };
  const size_t per_tree = (2 * size_t(l) + 1) * kBlockBytes;

  // ---- Round A (receiver): choose the noise positions, derandomize the tree OTs.
  std::vector<std::vector<uint32_t>> alpha(n);
  std::vector<Writer> wa(n);
  {
    std::vector<uint8_t> bb(T * l);
    for (uint32_t j = 0; j < n; ++j) {
      if (j == me) continue;
      alpha[j].resize(T);
      const auto& px = pool.peer[j].x;
      for (size_t t = 0; t < T; ++t) {
        const uint32_t a = prg.uniform(uint32_t(leaves));
        alpha[j][t] = a;
        for (unsigned lvl = 0; lvl < l; ++lvl)
          bb[t * l + lvl] = uint8_t(px[tree_ot(t / h, t % h, lvl)] ^ 1 ^ ((a >> (l - 1 - lvl)) & 1));
      }
      wa[j].bits_raw(bb.data(), T * l);
    }
  }
  auto inA = co_await P.exchange(make_outbox(wa, others), others);

  // ---- Round B (sender): GGM trees, OT messages for the level sums, corrections.
  std::vector<std::vector<Block>> nK(n), nM(n);
  std::vector<std::vector<uint8_t>> nx(n);
  std::vector<Writer> wb(n);
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    Reader rd(inA[j]);
    const std::vector<uint8_t> b = rd.bits_raw(T * l);
    rd.expect_done();
    nK[j].resize(rows);
    std::vector<Block> seeds(T);
    prg.fill(seeds.data(), T * kBlockBytes);
    Bytes mb(T * per_tree);
    const CrHash H(pair_sid(key, me, j), 0x51);
    const GgmKey gkey = ggm_key(key, me, j);
    const auto& pk = pool.peer[j].K;
    Block* out = nK[j].data();
    parallel_for(T, [&](size_t lo, size_t hi, unsigned) {
      Block sums[2 * 24];
      for (size_t t = lo; t < hi; ++t) {
        Block* lv = out + t * leaves;
        const uint64_t tree = inst0 * h + t;
        ggm_sender(gkey, tree, seeds[t], l, lv, sums);
        uint8_t* o = mb.data() + t * per_tree;
        for (unsigned lvl = 0; lvl < l; ++lvl) {
          Block q = pk[tree_ot(t / h, t % h, lvl)];
          if (b[t * l + lvl]) q ^= D;
          Block p0, p1;
          uint8_t u;
          H(tree * l + lvl, q, p0, u);
          H(tree * l + lvl, q ^ D, p1, u);
          p0 ^= sums[2 * lvl];
          p1 ^= sums[2 * lvl + 1];
          std::memcpy(o, p0.w, kBlockBytes);
          std::memcpy(o + kBlockBytes, p1.w, kBlockBytes);
          o += 2 * kBlockBytes;
        }
        Block corr = D;
        for (size_t i = 0; i < leaves; ++i) corr ^= lv[i];
        std::memcpy(o, corr.w, kBlockBytes);
      }
    });
    if (testing::silent_faults().party == int(me) && testing::silent_faults().corrupt_tree) mb[per_tree - 1] ^= 1;
    wb[j].raw(mb.data(), mb.size());
  }
  auto inB = co_await P.exchange(make_outbox(wb, others), others);

  // ---- Round C (receiver): rebuild the trees, send the check challenge and x'.
  std::vector<Block> VB(n);
  std::vector<Writer> wc(n);
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    check(inB[j].size() == T * per_tree, ErrorCode::Format, "silent ot: bad tree message");
    nM[j].resize(rows);
    nx[j].assign(rows, 0);
    uint8_t seed[32];
    prg.fill(seed, 32);
    const CrHash H(pair_sid(key, j, me), 0x51);
    const GgmKey gkey = ggm_key(key, j, me);
    const auto& pm = pool.peer[j].M;
    const auto& px = pool.peer[j].x;
    const uint8_t* msg = inB[j].data();
    Block* out = nM[j].data();
    uint8_t* ebits = nx[j].data();
    const auto& al = alpha[j];
    const unsigned nth = threads();
    std::vector<Wide> acc(nth);
    std::vector<Block> xa(nth);
    parallel_for(T, [&](size_t lo, size_t hi, unsigned th) {
      std::vector<Block> chi(leaves);
      Block got[24];
      for (size_t t = lo; t < hi; ++t) {
        Block* lv = out + t * leaves;
        const uint64_t tree = inst0 * h + t;
        const uint32_t a = al[t];
        const uint8_t* in = msg + t * per_tree;
        for (unsigned lvl = 0; lvl < l; ++lvl) {
          const unsigned want = 1 ^ ((a >> (l - 1 - lvl)) & 1);
          Block m, pad;
          uint8_t u;
          std::memcpy(m.w, in + (2 * lvl + want) * kBlockBytes, kBlockBytes);
          H(tree * l + lvl, pm[tree_ot(t / h, t % h, lvl)], pad, u);
          got[lvl] = m ^ pad;
        }
        ggm_receiver(gkey, tree, l, a, got, lv);
        Block corr;
        std::memcpy(corr.w, in + 2 * size_t(l) * kBlockBytes, kBlockBytes);
        for (size_t i = 0; i < leaves; ++i) corr ^= lv[i];
        lv[a] = corr;
        ebits[t * leaves + a] = 1;
        chi_for_tree(seed, tree, chi.data(), leaves);
        for (size_t i = 0; i < leaves; ++i) gf_mul_acc(acc[th], chi[i], lv[i]);
        xa[th] ^= chi[a];
      }
    });
    Wide all;
    Block xprime;
    for (unsigned th = 0; th < nth; ++th) {
      wide_xor(all, acc[th]);
      xprime ^= xa[th];
    }
    for (size_t cc = 0; cc < kLambdaBits; ++cc) {
      const Block u = unit(cc);
      gf_mul_acc(all, pm[check_ot(cc)], u);
      if (px[check_ot(cc)]) xprime ^= u;
    }
    VB[j] = gf_reduce(all);
    wc[j].raw(seed, 32);
    wc[j].raw(xprime.w, kBlockBytes);
  }
  auto inC = co_await P.exchange(make_outbox(wc, others), others);

  // ---- Round D (sender): the same combination on my leaves, as a digest.
  std::vector<Writer> wd(n);
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    check(inC[j].size() == 32 + kBlockBytes, ErrorCode::Format, "silent ot: bad check message");
    const uint8_t* seed = inC[j].data();
    Block xprime;
    std::memcpy(xprime.w, seed + 32, kBlockBytes);
    const auto& pk = pool.peer[j].K;
    const Block* out = nK[j].data();
    const unsigned nth = threads();
    std::vector<Wide> acc(nth);
    parallel_for(T, [&](size_t lo, size_t hi, unsigned th) {
      std::vector<Block> chi(leaves);
      for (size_t t = lo; t < hi; ++t) {
        const Block* lv = out + t * leaves;
        chi_for_tree(seed, inst0 * h + t, chi.data(), leaves);
        for (size_t i = 0; i < leaves; ++i) gf_mul_acc(acc[th], chi[i], lv[i]);
      }
    });
    Wide all;
    for (unsigned th = 0; th < nth; ++th) wide_xor(all, acc[th]);
    for (size_t cc = 0; cc < kLambdaBits; ++cc) gf_mul_acc(all, pk[check_ot(cc)], unit(cc));
    gf_mul_acc(all, xprime, D);
    const Bytes dg = check_digest(key, me, j, inst0, gf_reduce(all));
    wd[j].raw(dg.data(), 32);
  }
  auto inD = co_await P.exchange(make_outbox(wd, others), others);
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    check(inD[j].size() == 32, ErrorCode::Format, "silent ot: bad check digest");
    const Bytes dg = check_digest(key, j, me, inst0, VB[j]);
    if (!ct_equal(dg.data(), inD[j].data(), 32))
      fail(ErrorCode::Abort, "silent ot: tree consistency check failed for party " + std::to_string(j));
  }

  // ---- Local: apply the public d-local code to the k old entries of each
  // instance and add the sparse vectors.
  const size_t blk = 1024, nblk = rows / blk;
  const uint32_t d = prm.d;
  parallel_for(nblk, [&](size_t lo, size_t hi, unsigned) {
    std::vector<uint32_t> raw(blk * d);
    uint32_t idx[16];
    for (size_t bi = lo; bi < hi; ++bi) {
      const size_t r0 = bi * blk, q = r0 / N;
      const uint64_t inst = inst0 + q, within = bi - q * (N / blk);
      TurboShake128 x;
      x.absorb_str("pqc_mpc/silent/code/").absorb(key).absorb(&inst, 8).absorb(&within, 8);
      x.squeeze(raw.data(), raw.size() * 4);
      const size_t rb = base + q * cost;
      for (size_t r = 0; r < blk; ++r) {
        for (uint32_t e = 0; e < d; ++e) idx[e] = uint32_t((uint64_t(raw[r * d + e]) * k) >> 32);
        const size_t i = r0 + r;
        for (uint32_t j = 0; j < n; ++j) {
          if (j == me) continue;
          const auto& pp = pool.peer[j];
          const Block* pk = pp.K.data() + rb;
          const Block* pm = pp.M.data() + rb;
          const uint8_t* px = pp.x.data() + rb;
          Block sk = nK[j][i], sm = nM[j][i];
          uint8_t sx = nx[j][i];
          for (uint32_t e = 0; e < d; ++e) {
            sk ^= pk[idx[e]];
            sm ^= pm[idx[e]];
            sx ^= px[idx[e]];
          }
          nK[j][i] = sk;
          nM[j][i] = sm;
          nx[j][i] = sx;
        }
      }
    }
  });

  pool.pos += c * cost;
  for (uint32_t j = 0; j < n; ++j)
    if (j != me) append(pool, j, nK[j], nM[j], nx[j]);
  pool.total = pool.total - pool.pos + rows;
  pool.pos = 0;
}

// Makes at least `want` entries available, keeping enough for the next instance.
Task<void> refill(Protocol& P, OtSetup& S, CotPool& pool, size_t want) {
  const uint32_t n = P.parties(), me = P.party();
  const size_t cost = S.lpn.cost(), net = S.lpn.n() - cost;
  if (pool.available() < cost) {
    // Bootstrap: the first instance is paid for by the IKNP extension.
    if (pool.key.empty()) {
      Sha3_256 hh;
      hh.absorb_str("pqc_mpc/silent/run/").absorb(S.sid).absorb(&S.extensions[me == 0 ? 1 : 0], 8);
      pool.key = hh.digest();
    }
    const size_t cnt = cost - pool.available();
    BoolShares sh;
    std::vector<std::vector<uint8_t>> bits;
    co_await cot_extend_random(P, S, cnt, sh, bits);
    for (uint32_t j = 0; j < n; ++j) {
      if (j == me) continue;
      std::vector<Block> K(cnt), M(cnt);
      for (size_t i = 0; i < cnt; ++i) {
        K[i] = sh.K(j, i);
        M[i] = sh.M(j, i);
      }
      append(pool, j, K, M, bits[j]);
    }
    pool.total = pool.total - pool.pos + cnt;
    pool.pos = 0;
  }
  while (pool.available() < want + cost) {
    const size_t shortfall = want + cost - pool.available();
    size_t c = (shortfall + net - 1) / net;
    c = std::min({c, pool.available() / cost, size_t(4)});  // bounded by the reserve and by memory
    co_await run_instances(P, S, pool, std::max<size_t>(c, 1));
  }
}

Task<void> silent_take(Protocol& P, OtSetup& S, CotPool& pool, const std::vector<uint8_t>& choice, BoolShares& out) {
  const uint32_t n = P.parties(), me = P.party();
  const size_t m = choice.size();
  S.lpn.validate();
  if (pool.available() < m + S.lpn.cost()) co_await refill(P, S, pool, m);
  const size_t p0 = pool.pos;
  pool.pos += m;
  pool.served += m;
  const auto others = P.everyone_else();
  // Derandomize: publish choice ^ (my random bit) to each peer.
  std::vector<Writer> w(n);
  std::vector<uint8_t> dbits(m);
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    const uint8_t* px = pool.peer[j].x.data() + p0;
    for (size_t i = 0; i < m; ++i) dbits[i] = uint8_t((choice[i] ^ px[i]) & 1);
    w[j].bits_raw(dbits.data(), m);
  }
  auto in = co_await P.exchange(make_outbox(w, others), others);
  out = BoolShares(n, me, m);
  out.bit = choice;
  const Block D = S.gk.delta;
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    Reader rd(in[j]);
    const std::vector<uint8_t> dj = rd.bits_raw(m);
    rd.expect_done();
    const Block* pk = pool.peer[j].K.data() + p0;
    const Block* pm = pool.peer[j].M.data() + p0;
    for (size_t i = 0; i < m; ++i) {
      out.M(j, i) = pm[i];
      out.K(j, i) = pk[i] ^ masked(dj[i], D);
    }
  }
}

}  // namespace

Task<void> cot_all(Protocol& P, OtSetup& S, const std::vector<uint8_t>& choice, BoolShares& out) {
  check(S.n == P.parties() && S.me == P.party(), ErrorCode::BadArg, "cot: setup does not match protocol");
  S.require_usable();
  if (S.cot_mode != CotMode::Silent || !S.pool) {
    co_await cot_extend_all(P, S, choice, out);
    co_return;
  }
  try {
    co_await silent_take(P, S, *S.pool, choice, out);
  } catch (...) {
    S.retired = true;  // a failed check may have leaked noise positions or key bits
    throw;
  }
}

}  // namespace pqc_mpc::ot
