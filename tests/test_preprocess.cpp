// Dealer-free preprocessing: ML-KEM, base OT, OT extension, aBits, triples.
#include <chrono>

#include "test.h"

using namespace pqc_mpc;

namespace {

double since(std::chrono::steady_clock::time_point t0) {
  return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
}

std::vector<std::shared_ptr<ot::OtSetup>> run_setup(uint32_t n, std::vector<uint32_t> moduli = {}) {
  std::vector<std::unique_ptr<pre::SetupProtocol>> sp;
  std::vector<Protocol*> ps;
  for (uint32_t i = 0; i < n; ++i) {
    sp.push_back(std::make_unique<pre::SetupProtocol>(n, i, moduli));
    ps.push_back(sp.back().get());
  }
  run_local(ps);
  std::vector<std::shared_ptr<ot::OtSetup>> out;
  for (auto& s : sp) out.push_back(s->setup());
  return out;
}

std::vector<std::shared_ptr<pre::PreprocessedRandomness>> run_preprocess(
    const std::vector<std::shared_ptr<ot::OtSetup>>& setups, size_t bits, size_t triples, size_t chunk,
    uint64_t* bytes = nullptr) {
  std::vector<std::unique_ptr<pre::PreprocessProtocol>> pp;
  std::vector<Protocol*> ps;
  for (auto& s : setups) {
    pp.push_back(std::make_unique<pre::PreprocessProtocol>(s, bits, triples, chunk));
    ps.push_back(pp.back().get());
  }
  uint64_t b = run_local(ps);
  if (bytes) *bytes = b;
  std::vector<std::shared_ptr<pre::PreprocessedRandomness>> out;
  for (auto& p : pp) out.push_back(p->result());
  return out;
}

// Runs fn(party, protocol) as an n-party protocol.
void run_fn(uint32_t n, std::function<Task<void>(uint32_t, Protocol&)> fn) {
  std::vector<std::unique_ptr<t::FnProtocol>> v;
  std::vector<Protocol*> ps;
  for (uint32_t i = 0; i < n; ++i) {
    v.push_back(std::make_unique<t::FnProtocol>(n, i, [fn, i](Protocol& P) { return fn(i, P); }));
    ps.push_back(v.back().get());
  }
  run_local(ps);
}

}  // namespace

TEST_CASE(mlkem_roundtrip_all_levels) {
  for (auto L : {mlkem::Level::ML_KEM_512, mlkem::Level::ML_KEM_768, mlkem::Level::ML_KEM_1024}) {
    const auto& P = mlkem::params(L);
    for (int it = 0; it < 20; ++it) {
      auto kp = mlkem::keygen(L);
      REQUIRE(kp.ek.size() == P.ek_bytes() && kp.dk.size() == P.dk_bytes());
      Bytes ct;
      Bytes k = mlkem::encaps(L, kp.ek, ct);
      REQUIRE(ct.size() == P.ct_bytes());
      REQUIRE(mlkem::decaps(L, kp.dk, ct) == k);
      ct[it] ^= 1;  // implicit rejection: a different, pseudorandom key
      REQUIRE(mlkem::decaps(L, kp.dk, ct) != k);
    }
    // Non-canonical encapsulation keys are rejected.
    auto kp = mlkem::keygen(L);
    kp.ek[0] = 0xFF;
    kp.ek[1] |= 0x0F;
    Bytes ct;
    REQUIRE_THROWS_CODE(mlkem::encaps(L, kp.ek, ct), ErrorCode::BadArg);
  }
  // Deterministic key generation (cross-checked against OpenSSL 3.6 in development).
  uint8_t dz[64];
  for (int i = 0; i < 64; ++i) dz[i] = uint8_t(i);
  auto a = mlkem::keygen_internal(mlkem::Level::ML_KEM_768, dz, dz + 32);
  auto b = mlkem::keygen_internal(mlkem::Level::ML_KEM_768, dz, dz + 32);
  REQUIRE(a.ek == b.ek && a.dk == b.dk);
}

TEST_CASE(gf2k_field_laws) {
  Prg prg;
  Block one;
  one.w[0] = 1;
  for (int it = 0; it < 500; ++it) {
    Block a, b, c;
    prg.fill(a.w, kBlockBytes);
    prg.fill(b.w, kBlockBytes);
    prg.fill(c.w, kBlockBytes);
    REQUIRE(ot::gf_mul(a, one) == a);
    REQUIRE(ot::gf_mul(a, b) == ot::gf_mul(b, a));
    REQUIRE(ot::gf_mul(ot::gf_mul(a, b), c) == ot::gf_mul(a, ot::gf_mul(b, c)));
    REQUIRE(ot::gf_mul(a, b ^ c) == (ot::gf_mul(a, b) ^ ot::gf_mul(a, c)));
  }
  // x * x^(k-1) = x^k = reduction polynomial tail.
  Block x, top;
  x.w[0] = 2;
  top.w[kBlockWords - 1] = uint64_t(1) << 63;
  Block r = ot::gf_mul(x, top);
  REQUIRE(r.w[0] == (kLambdaBits == 128 ? 0x87ULL : 0x425ULL));
}

TEST_CASE(transpose64_matches_naive) {
  Prg prg;
  uint64_t a[64], b[64];
  prg.fill(a, sizeof(a));
  std::memcpy(b, a, sizeof(a));
  ot::transpose64(b);
  for (int i = 0; i < 64; ++i)
    for (int j = 0; j < 64; ++j) REQUIRE(((a[i] >> j) & 1) == ((b[j] >> i) & 1));
}

TEST_CASE(base_ot_and_correlated_ot_extension) {
  const uint32_t n = 3;
  auto setups = run_setup(n);
  // The base OTs leave exactly the right seed for each delta bit.
  for (uint32_t i = 0; i < n; ++i)
    for (uint32_t j = 0; j < n; ++j) {
      if (i == j) continue;
      for (size_t c = 0; c < kLambdaBits; ++c) {
        const bool dc = (setups[j]->gk.delta.w[c / 64] >> (c % 64)) & 1;
        REQUIRE(setups[j]->send_seed[i][c] == (dc ? setups[i]->recv_seed1[j][c] : setups[i]->recv_seed0[j][c]));
      }
    }
  // Persisted setups keep working.
  for (auto& s : setups) s = ot::OtSetup::deserialize(s->serialize());
  for (int round = 0; round < 2; ++round) {
    const size_t m = 1000 + 37 * round;
    std::vector<BoolShares> out(n);
    run_fn(n, [&](uint32_t i, Protocol& P) -> Task<void> {
      Prg prg;
      std::vector<uint8_t> x(m);
      for (auto& b : x) b = prg.bit();
      co_await ot::cot_extend_all(P, *setups[i], x, out[i]);
    });
    for (uint32_t i = 0; i < n; ++i)
      for (uint32_t j = 0; j < n; ++j) {
        if (i == j) continue;
        for (size_t k = 0; k < m; ++k)
          REQUIRE(out[i].M(j, k) == (out[j].K(i, k) ^ masked(out[i].bit[k], setups[j]->gk.delta)));
      }
  }
}

TEST_CASE(cot_kos_check_catches_bad_receiver) {
  const uint32_t n = 2;
  auto setups = run_setup(n);
  for (auto& s : setups[1]->recv_seed1[0]) s[0] ^= 1;  // party 1 corrupts every column
  bool aborted = false;
  try {
    run_fn(n, [&](uint32_t i, Protocol& P) -> Task<void> {
      std::vector<uint8_t> x(500, 1);
      BoolShares out;
      co_await ot::cot_extend_all(P, *setups[i], x, out);
    });
  } catch (const Error& e) {
    aborted = e.code() == ErrorCode::Abort;
  }
  REQUIRE(aborted);
}

TEST_CASE(bucket_sizes) {
  REQUIRE(pre::bucket_size(size_t(1) << 20) == 3);
  REQUIRE(pre::bucket_size(size_t(1) << 16) == 4);
  REQUIRE(pre::bucket_size(4096) == 5);
}

TEST_CASE(dealer_free_bits_and_triples) {
  for (uint32_t n : {2u, 3u}) {
    auto setups = run_setup(n);
    auto t0 = std::chrono::steady_clock::now();
    uint64_t bytes = 0;
    const size_t nb = 300, nt = 5000;
    auto stores = run_preprocess(setups, nb, nt, 2000, &bytes);
    std::printf("    n=%u: %zu triples + %zu bits in %.2fs, %.1f MB\n", n, nt, nb, since(t0), double(bytes) / 1e6);
    for (auto& s : stores) REQUIRE(s->triples_available() == nt && s->bits_available() == nb);
    // Round-trip the stores through bytes.
    for (auto& s : stores) s = pre::PreprocessedRandomness::deserialize(s->serialize());
    std::vector<std::vector<uint8_t>> A(n), B(n), C(n), R(n);
    run_fn(n, [&](uint32_t i, Protocol& P) -> Task<void> {
      auto& st = *stores[i];
      BoolShares a, b, c;
      st.and_triples("t", nt, a, b, c);
      BoolShares r = st.random_bits("r", nb);
      A[i] = co_await open_to_all(P, st.global_keys(), a);  // MAC-checked
      B[i] = co_await open_to_all(P, st.global_keys(), b);
      C[i] = co_await open_to_all(P, st.global_keys(), c);
      R[i] = co_await open_to_all(P, st.global_keys(), r);
    });
    size_t ones = 0;
    for (size_t k = 0; k < nt; ++k) {
      REQUIRE(C[0][k] == (A[0][k] & B[0][k]));
      ones += A[0][k];
    }
    REQUIRE(ones > nt / 3 && ones < 2 * nt / 3);  // a looks uniform
    for (uint32_t i = 1; i < n; ++i) REQUIRE(A[i] == A[0] && C[i] == C[0] && R[i] == R[0]);
    REQUIRE_THROWS_CODE(stores[0]->random_bits("more", 1), ErrorCode::State);
  }
}

TEST_CASE(leaky_and_check_catches_cheating) {
  const uint32_t n = 3;
  auto setups = run_setup(n);
  pre::testing::faults() = {1, true};
  bool aborted = false;
  try {
    run_preprocess(setups, 0, 500, 500);
  } catch (const Error& e) {
    aborted = e.code() == ErrorCode::Abort;
  }
  pre::testing::faults() = {};
  REQUIRE(aborted);
}

TEST_CASE(gmw_and_garbling_on_dealer_free_material) {
  const uint32_t n = 3;
  const size_t C = 64;
  Builder Bd;
  auto a = Bd.secrets(8), b = Bd.secrets(8);
  Bd.output(Bd.add(a, b, 8));
  Bd.output(Bd.less_than(a, b));
  const Circuit circ = Bd.finish();
  // Comparator for garbling (single output wire).
  Builder Bg;
  auto ga = Bg.secrets(8), gb = Bg.pubs(8);
  Bg.output(Bg.less_than(ga, gb));
  auto gcirc = std::make_shared<const Circuit>(Bg.finish());

  auto setups = run_setup(n);
  const size_t ands = circ.and_count() * C + gcirc->garbled_and_count() + 64;
  auto stores = run_preprocess(setups, 16 * C + 64, ands, 1 << 14);
  Prg prg;
  std::vector<uint32_t> av(C), bv(C);
  for (size_t i = 0; i < C; ++i) {
    av[i] = prg.uniform(256);
    bv[i] = prg.uniform(256);
  }
  std::vector<std::vector<uint8_t>> out(n);
  std::vector<int> gc_out(n, -1);
  run_fn(n, [&](uint32_t i, Protocol& P) -> Task<void> {
    auto& st = *stores[i];
    const GlobalKeys& gk = st.global_keys();
    // Input sharing: open random bits, publish the difference.
    std::vector<BoolShares> sec;
    for (int which = 0; which < 2; ++which)
      for (int k = 0; k < 8; ++k) {
        BoolShares r = st.random_bits("in", C);
        auto rv = co_await open_to_all(P, gk, r);
        std::vector<uint8_t> diff(C);
        for (size_t j = 0; j < C; ++j) diff[j] = rv[j] ^ (((which ? bv : av)[j] >> k) & 1);
        r.xor_public(diff, gk.delta);
        sec.push_back(std::move(r));
      }
    auto outs = co_await gmw_eval(P, st, "gmw", circ, sec, {}, C);
    std::vector<const BoolShares*> parts;
    for (auto& o : outs) parts.push_back(&o);
    out[i] = co_await open_to_all(P, gk, BoolShares::concat(parts));

    // Garbled comparator on instance 0: secret a (8 shared bits), public b.
    BoolShares gin(n, P.party(), 8);
    for (int k = 0; k < 8; ++k) gin.set(size_t(k), sec[size_t(k)], 0);
    GarbledCircuit gc;
    co_await garble_offline(P, st, "gc", gcirc, gin, gc);
    std::vector<uint8_t> pubv(8);
    for (int k = 0; k < 8; ++k) pubv[size_t(k)] = (bv[0] >> k) & 1;
    std::vector<Writer> w(n);
    if (i != 0) w[0].bytes(garbler_public_labels(gc, gk, pubv));
    auto in = co_await P.exchange(make_outbox(w, i ? P.only(0) : P.nobody()), i ? P.nobody() : P.everyone_else());
    if (i == 0) {
      std::vector<Bytes> labels(n);
      for (uint32_t j = 1; j < n; ++j) {
        Reader rd(in[j]);
        labels[j] = rd.bytes();
      }
      gc_out[0] = garbled_evaluate(gc, gk, pubv, labels).value;
    }
  });
  for (size_t j = 0; j < C; ++j) {
    uint32_t s = 0;
    for (int k = 0; k < 8; ++k) s |= uint32_t(out[0][k * C + j]) << k;
    REQUIRE(s == ((av[j] + bv[j]) & 255));
    REQUIRE(out[0][8 * C + j] == (av[j] < bv[j]));
  }
  REQUIRE(gc_out[0] == int(av[0] < bv[0]));
}

namespace {
// Forwards to another provider and counts what is consumed.
class Counting : public CorrelatedRandomness {
 public:
  explicit Counting(std::shared_ptr<CorrelatedRandomness> in) : in_(std::move(in)) {}
  uint32_t parties() const override { return in_->parties(); }
  uint32_t party() const override { return in_->party(); }
  const GlobalKeys& global_keys() const override { return in_->global_keys(); }
  BoolShares random_bits(const std::string& l, size_t c) override {
    bits += c;
    return in_->random_bits(l, c);
  }
  void and_triples(const std::string& l, size_t c, BoolShares& a, BoolShares& b, BoolShares& cc) override {
    triples += c;
    in_->and_triples(l, c, a, b, cc);
  }
  void edabits(const std::string& l, uint32_t m, uint32_t nb, size_t c, ArithShares& v,
               std::vector<BoolShares>& bs) override {
    in_->edabits(l, m, nb, c, v, bs);
  }
  size_t bits = 0, triples = 0;

 private:
  std::shared_ptr<CorrelatedRandomness> in_;
};
}  // namespace

SLOW_TEST_CASE(threshold_mldsa_on_dealer_free_boolean_preprocessing) {
  const auto L = tmldsa::Level::ML_DSA_44;
  const uint32_t n = 2;
  const auto& tp = tmldsa::tparams(L);

  // 1. Measure what keygen and one presign consume (with a dealer).
  size_t kg_bits = 0, kg_tri = 0, ps_bits = 0, ps_tri = 0;
  {
    auto d = tmldsa::make_dealer(L, n);
    std::vector<std::shared_ptr<Counting>> cnt;
    std::vector<std::unique_ptr<tmldsa::KeyGenProtocol>> kg;
    std::vector<Protocol*> ps;
    for (uint32_t i = 0; i < n; ++i) {
      cnt.push_back(std::make_shared<Counting>(d->endpoint(i)));
      kg.push_back(std::make_unique<tmldsa::KeyGenProtocol>(L, cnt.back()));
      ps.push_back(kg.back().get());
    }
    run_local(ps);
    kg_bits = cnt[0]->bits;
    kg_tri = cnt[0]->triples;
    std::vector<std::unique_ptr<tmldsa::PresignProtocol>> pr;
    ps.clear();
    for (uint32_t i = 0; i < n; ++i) {
      cnt[i]->bits = cnt[i]->triples = 0;
      pr.push_back(std::make_unique<tmldsa::PresignProtocol>(kg[i]->key_share(), cnt[i]));
      ps.push_back(pr.back().get());
    }
    run_local(ps);
    ps_bits = cnt[0]->bits;
    ps_tri = cnt[0]->triples;
    std::printf("    consumption: keygen %zu bits / %zu triples, presign %zu bits / %zu triples\n", kg_bits, kg_tri,
                ps_bits, ps_tri);
  }

  // 2. Dealer-free setup; edaBits still come from a dealer given the parties' keys.
  auto t0 = std::chrono::steady_clock::now();
  auto setups = run_setup(n, {mldsa::Q, tp.p});
  std::vector<GlobalKeys> keys;
  for (auto& s : setups) keys.push_back(s->gk);
  auto eda = TrustedDealer::create_with_keys(keys);
  std::printf("    base OT setup %.2fs\n", since(t0));

  auto stores_for = [&](size_t bits, size_t tri) {
    auto t1 = std::chrono::steady_clock::now();
    uint64_t bytes = 0;
    auto st = run_preprocess(setups, bits, tri, size_t(1) << 16, &bytes);
    std::printf("    preprocessing %zu triples: %.2fs, %.0f MB\n", tri, since(t1), double(bytes) / 1e6);
    for (uint32_t i = 0; i < n; ++i) st[i]->set_fallback(eda->endpoint(i));
    return st;
  };

  // 3. Keygen on dealer-free Boolean material (2x margin for rejection sampling).
  auto kst = stores_for(2 * kg_bits + 64, 2 * kg_tri + 1024);
  std::vector<std::unique_ptr<tmldsa::KeyGenProtocol>> kg;
  std::vector<Protocol*> ps;
  for (uint32_t i = 0; i < n; ++i) {
    kg.push_back(std::make_unique<tmldsa::KeyGenProtocol>(L, kst[i]));
    ps.push_back(kg.back().get());
  }
  run_local(ps);
  auto pk = kg[0]->key_share()->pk;

  // 4. Presign + online until an attempt signs.
  const Bytes msg = {'d', 'e', 'a', 'l', 'e', 'r', '-', 'f', 'r', 'e', 'e'};
  Bytes sig;
  for (int attempt = 1; sig.empty(); ++attempt) {
    REQUIRE(attempt <= 40);
    auto st = stores_for(ps_bits + ps_bits / 2 + 64, ps_tri + ps_tri / 2 + 1024);
    std::vector<std::unique_ptr<tmldsa::PresignProtocol>> pr;
    ps.clear();
    for (uint32_t i = 0; i < n; ++i) {
      pr.push_back(std::make_unique<tmldsa::PresignProtocol>(kg[i]->key_share(), st[i]));
      ps.push_back(pr.back().get());
    }
    run_local(ps);
    std::vector<std::unique_ptr<tmldsa::SignOnlineProtocol>> on;
    ps.clear();
    for (uint32_t i = 0; i < n; ++i) {
      on.push_back(std::make_unique<tmldsa::SignOnlineProtocol>(kg[i]->key_share(), pr[i]->take_presignature(), msg));
      ps.push_back(on.back().get());
    }
    run_local(ps);
    std::printf("    attempt %d: %s\n", attempt,
                on[0]->outcome() == tmldsa::AttemptOutcome::Signed ? "signed" : "rejected");
    if (on[0]->outcome() == tmldsa::AttemptOutcome::Signed) sig = on[0]->signature();
  }
  REQUIRE(mldsa::verify(L, pk, msg.data(), msg.size(), sig));
}
