#include "pqc_mpc/preprocess.h"

#include <cmath>
#include <numeric>

#include "pqc_mpc/keccak.h"
#include "pqc_mpc/mpc.h"
#include "pqc_mpc/random.h"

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
  Shake128 x;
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

Task<BoolShares> abits(Protocol& P, ot::OtSetup& S, const Bytes& sid, size_t count) {
  const uint32_t n = P.parties(), me = P.party();
  const size_t total = count + kRhoBits;
  Prg prg;
  std::vector<uint8_t> x(total);
  prg.fill(x.data(), total);
  for (auto& b : x) b &= 1;
  const uint64_t call = S.extensions[me == 0 ? 1 : 0];
  BoolShares sh;
  co_await ot::cot_extend_all(P, S, x, sh);

  // Consistency: open rho random combinations, each masked by one extra bit,
  // and compare the opened values across parties.
  const Bytes seed = co_await coin_toss(P, sid, "abits/" + std::to_string(call));
  std::vector<uint64_t> sel(count);
  {
    Shake128 xof;
    xof.absorb_str("pqc_mpc/pre/abit-sel/").absorb(seed);
    xof.squeeze(sel.data(), count * 8);
  }
  BoolShares chk(n, me, kRhoBits);
  for (uint32_t c = 0; c < kRhoBits; ++c) chk.set(c, sh, count + c);
  for (size_t i = 0; i < count; ++i) {
    const uint64_t s = sel[i];
    for (uint32_t c = 0; c < kRhoBits; ++c)
      if ((s >> c) & 1) chk.xor_elem(c, sh, i);
  }
  const auto opened = co_await open_to_all(P, S.gk, chk);
  co_await echo_check(P, bits_digest(opened), "aBit consistency");
  co_return sh.slice(0, count);
}

// ------------------------------------------------------------------ leaky AND

Task<void> leaky_triples(Protocol& P, ot::OtSetup& S, const Bytes& sid, size_t L, BoolShares& x, BoolShares& y,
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

  // Half-AND on bits (shares of x_j * y_i) and on blocks (shares of x_j * Phi_i)
  // share one hash call per key.
  std::vector<Block> phi(L), G(L);
  std::vector<uint8_t> v(L, 0), hb(L);
  for (size_t i = 0; i < L; ++i) phi[i] = times_delta(y, i, D);
  std::vector<Writer> w(n);
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    std::vector<Block> U(L);
    for (size_t i = 0; i < L; ++i) {
      Block h0, h1;
      uint8_t b0, b1;
      const Block& K = x.K(j, i);
      H(tweak(i, me, j), K, h0, b0);
      H(tweak(i, me, j), K ^ D, h1, b1);
      hb[i] = b0 ^ b1 ^ y.bit[i];
      v[i] ^= b0;
      U[i] = h0 ^ h1 ^ phi[i];
      G[i] ^= h0;
    }
    if (testing::faults().party == int(me) && testing::faults().flip_half_and && j == (me + 1) % n)
      for (auto& bb : hb) bb ^= 1;
    w[j].bits_raw(hb.data(), L);
    w[j].raw(U.data(), L * kBlockBytes);
  }
  auto in = co_await P.exchange(make_outbox(w, others), others);
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    Reader rd(in[j]);
    const auto hj = rd.bits_raw(L);
    const uint8_t* up = rd.ptr(L * kBlockBytes);
    rd.expect_done();
    for (size_t i = 0; i < L; ++i) {
      Block hm, Uj;
      uint8_t bm;
      std::memcpy(Uj.w, up + i * kBlockBytes, kBlockBytes);
      H(tweak(i, j, me), x.M(j, i), hm, bm);
      v[i] ^= bm ^ (x.bit[i] & hj[i]);
      G[i] ^= hm ^ masked(x.bit[i], Uj);
    }
  }

  // z = x*y (if everyone was honest); publish d = z ^ r and set <z> = <r> ^ d.
  std::vector<uint8_t> d(L);
  for (size_t i = 0; i < L; ++i) {
    G[i] ^= masked(x.bit[i], phi[i]);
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

  // Check: sum_i (G_i ^ z-share * Delta) = (xy ^ z) * Delta must vanish.
  const Bytes seed = co_await coin_toss(P, sid, "laand-chi");
  const auto chi = expand_blocks(seed, "laand-chi", L);
  ot::Wide acc;
  for (size_t i = 0; i < L; ++i) ot::gf_mul_acc(acc, chi[i], G[i] ^ times_delta(z, i, D));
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

// ------------------------------------------------------------------ bucketing

Task<void> and_triples(Protocol& P, ot::OtSetup& S, const Bytes& sid, size_t L, BoolShares& a, BoolShares& b,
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

void PreprocessedRandomness::edabits(const std::string& label, uint32_t modulus, uint32_t nbits, size_t count,
                                     ArithShares& value, std::vector<BoolShares>& bits) {
  if (!fallback_)
    fail(ErrorCode::State, "preprocessing: edaBits ('" + label +
                               "') need the arithmetic layer, which is not dealer-free yet; set a fallback provider");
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
  w.u32(1);
  w.u32(n_);
  w.u32(me_);
  gk_.serialize(w);
  bits_.slice(bits_off_, bits_available()).serialize(w);
  ta_.slice(tri_off_, triples_available()).serialize(w);
  tb_.slice(tri_off_, triples_available()).serialize(w);
  tc_.slice(tri_off_, triples_available()).serialize(w);
  return w.take();
}

std::shared_ptr<PreprocessedRandomness> PreprocessedRandomness::deserialize(const Bytes& b) {
  Reader r(b);
  check(std::memcmp(r.ptr(4), "PQPR", 4) == 0, ErrorCode::Format, "preprocessing: bad magic");
  check(r.u32() == 1, ErrorCode::Format, "preprocessing: unsupported version");
  const uint32_t n = r.u32(), me = r.u32();
  check(n >= 2 && me < n, ErrorCode::Format, "preprocessing: bad party indices");
  auto s = std::make_shared<PreprocessedRandomness>(n, me, GlobalKeys::deserialize(r));
  s->bits_ = BoolShares::deserialize(r);
  s->ta_ = BoolShares::deserialize(r);
  s->tb_ = BoolShares::deserialize(r);
  s->tc_ = BoolShares::deserialize(r);
  r.expect_done();
  for (const BoolShares* x : {&s->bits_, &s->ta_, &s->tb_, &s->tc_})
    check(x->n == n && x->me == me, ErrorCode::Format, "preprocessing: share parties mismatch");
  check(s->ta_.size == s->tb_.size && s->tb_.size == s->tc_.size, ErrorCode::Format, "preprocessing: triple sizes");
  return s;
}

// ------------------------------------------------------------------ protocols

SetupProtocol::SetupProtocol(uint32_t n, uint32_t me, std::vector<uint32_t> moduli)
    : Protocol(n, me, kSetupCode), moduli_(std::move(moduli)) {}

std::shared_ptr<ot::OtSetup> SetupProtocol::setup() const {
  check(finished() && setup_, ErrorCode::State, "setup: protocol not finished");
  return setup_;
}

Task<void> SetupProtocol::body() { setup_ = co_await ot::base_ot_setup(*this, moduli_); }

PreprocessProtocol::PreprocessProtocol(std::shared_ptr<ot::OtSetup> setup, size_t bits, size_t triples, size_t chunk)
    : Protocol(setup->n, setup->me, kPreprocessCode), setup_(std::move(setup)), bits_(bits), triples_(triples),
      chunk_(chunk) {
  check(chunk_ >= 1, ErrorCode::BadArg, "preprocess: chunk must be positive");
}

std::shared_ptr<PreprocessedRandomness> PreprocessProtocol::result() const {
  check(finished() && out_, ErrorCode::State, "preprocess: protocol not finished");
  return out_;
}

Task<void> PreprocessProtocol::body() {
  const Bytes sid = co_await agree_session_id(*this, "preprocess");
  auto out = std::make_shared<PreprocessedRandomness>(parties(), party(), setup_->gk);
  if (bits_) out->add_bits(co_await abits(*this, *setup_, tagged(sid, "bits"), bits_));
  size_t remaining = triples_;
  for (uint64_t k = 0; remaining; ++k) {
    const size_t L = std::min(chunk_, remaining);
    BoolShares a, b, c;
    co_await and_triples(*this, *setup_, tagged(sid, "triples/" + std::to_string(k)), L, a, b, c);
    out->add_triples(a, b, c);
    remaining -= L;
  }
  out_ = std::move(out);
}

}  // namespace pqc_mpc::pre
