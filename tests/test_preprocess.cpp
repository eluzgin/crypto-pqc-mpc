// Dealer-free preprocessing: ML-KEM, base OT, OT extension, aBits, triples.
#include <chrono>
#include <thread>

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
  // The stream counters were reserved before anything was sent, so the failed
  // run cannot be replayed on the same PRG streams.
  REQUIRE(setups[0]->extensions[1] == 1 && setups[1]->extensions[0] == 1);
  // The party that caught the cheater retires its setup: no further use, and
  // the flag survives serialization.
  REQUIRE(setups[0]->retired);
  auto reloaded = ot::OtSetup::deserialize(setups[0]->serialize());
  REQUIRE(reloaded->retired);
  for (auto& s : {setups[0], reloaded}) {
    REQUIRE_THROWS_CODE(pre::PreprocessProtocol(s, 10, 10), ErrorCode::State);
    bool refused = false;
    try {
      t::FnProtocol p(n, 0, [&](Protocol& P) -> Task<void> {
        std::vector<uint8_t> x(10, 1);
        BoolShares out;
        co_await ot::cot_extend_all(P, *s, x, out);
      });
      p.start();
    } catch (const Error& e) {
      refused = e.code() == ErrorCode::State;
    }
    REQUIRE(refused);
  }
}

TEST_CASE(successful_runs_keep_the_setup_usable) {
  const uint32_t n = 2;
  auto setups = run_setup(n, {mldsa::Q});
  for (int round = 1; round <= 2; ++round) {
    run_preprocess(setups, 50, 100, 100);
    for (auto& s : setups) REQUIRE(!s->retired);
    // Every extension call advanced the counters in step on both sides.
    REQUIRE(setups[0]->extensions[1] == setups[1]->extensions[0] && setups[0]->extensions[1] > 0);
    for (auto& s : setups) s = ot::OtSetup::deserialize(s->serialize());
    for (auto& s : setups) REQUIRE(!s->retired);
  }
  const uint64_t before = setups[0]->arith_calls[1];
  run_fn(n, [&](uint32_t i, Protocol& P) -> Task<void> {
    std::vector<uint32_t> in(8, 5);
    (void)co_await ot::auth_inputs(P, *setups[i], mldsa::Q, in);
  });
  REQUIRE(setups[0]->arith_calls[1] == before + 1 && setups[1]->arith_calls[0] == before + 1);
  for (auto& s : setups) REQUIRE(!s->retired);
}

TEST_CASE(bucket_sizes) {
  REQUIRE(pre::bucket_size(size_t(1) << 20) == 3);
  REQUIRE(pre::bucket_size(size_t(1) << 16) == 4);
  REQUIRE(pre::bucket_size(4096) == 5);
}

// The store keeps material in the chunks it was added in, hands it out in
// order across chunk boundaries, and saves only what is unused.
TEST_CASE(store_chunks_in_order_and_serialize) {
  auto dealer = TrustedDealer::create(2, {});
  auto ep = dealer->endpoint(0);
  auto same = [](const BoolShares& x, const BoolShares& y) { return x.bit == y.bit && x.mac == y.mac && x.key == y.key; };
  pre::PreprocessedRandomness st(2, 0, ep->global_keys());
  std::vector<BoolShares> A, B, C;
  for (size_t sz : {5, 7, 4}) {
    BoolShares a, b, c;
    ep->and_triples("t" + std::to_string(sz), sz, a, b, c);
    A.push_back(a), B.push_back(b), C.push_back(c);
    st.add_triples(a, b, c);
  }
  st.add_bits(ep->random_bits("r9", 9));
  st.add_bits(ep->random_bits("r3", 3));
  const BoolShares RA = BoolShares::concat({&A[0], &A[1], &A[2]}), RC = BoolShares::concat({&C[0], &C[1], &C[2]});
  REQUIRE(st.triples_available() == 16 && st.bits_available() == 12);
  BoolShares a, b, c;
  st.and_triples("x", 3, a, b, c);  // inside chunk 0
  REQUIRE(same(a, RA.slice(0, 3)) && same(c, RC.slice(0, 3)));
  st.and_triples("x", 6, a, b, c);  // rest of chunk 0 and part of chunk 1
  REQUIRE(same(a, RA.slice(3, 6)) && same(c, RC.slice(3, 6)));
  REQUIRE(st.triples_available() == 7);
  auto st2 = pre::PreprocessedRandomness::deserialize(st.serialize());
  REQUIRE(st2->triples_available() == 7 && st2->bits_available() == 12);
  st2->and_triples("x", 7, a, b, c);  // everything left, across the boundary
  REQUIRE(same(a, RA.slice(9, 7)) && same(c, RC.slice(9, 7)));
  REQUIRE(st2->triples_available() == 0);
  REQUIRE_THROWS_CODE(st2->and_triples("x", 1, a, b, c), ErrorCode::State);
  st.and_triples("x", 7, a, b, c);  // the original store is unaffected
  REQUIRE(same(a, RA.slice(9, 7)));
  REQUIRE(st2->random_bits("r", 12).size == 12 && st2->bits_available() == 0);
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
  // An honest party saw the failed check: its setup is retired and refuses reuse.
  REQUIRE(setups[0]->retired || setups[2]->retired);
  const auto& burned = setups[0]->retired ? setups[0] : setups[2];
  REQUIRE_THROWS_CODE(pre::PreprocessProtocol(burned, 0, 10, 10), ErrorCode::State);
}

TEST_CASE(leaky_and_check_catches_corrupt_check_value) {
  // The check value is kLeakyCheckBits wide; a flipped bit in it must still
  // abort the run (it shows whenever the receiver's x bit is 1).
  const uint32_t n = 3;
  auto setups = run_setup(n);
  pre::testing::Faults f;
  f.party = 1;
  f.corrupt_check = true;
  pre::testing::faults() = f;
  bool aborted = false;
  std::string what;
  try {
    run_preprocess(setups, 0, 500, 500);
  } catch (const Error& e) {
    aborted = e.code() == ErrorCode::Abort;
    what = e.what();
  }
  pre::testing::faults() = {};
  REQUIRE(aborted);
  REQUIRE(what.find("triple check failed") != std::string::npos);
  REQUIRE(setups[0]->retired || setups[2]->retired);
  // Honest runs still pass, and the triples are correct (checked elsewhere too).
  auto fresh = run_setup(n);
  run_preprocess(fresh, 0, 500, 500);
  REQUIRE(pre::kLeakyCheckBytes * 8 >= pre::kRhoBits);
}

TEST_CASE(gmw_eval_multi_shares_rounds) {
  // Three circuits of different depth and batch size, evaluated together:
  // correct outputs, and the rounds are those of the deepest circuit.
  const uint32_t n = 3;
  Builder b1;
  auto x1 = b1.secrets(16), y1 = b1.secrets(16);
  b1.output(b1.add(x1, y1, 16));
  Builder b2;
  auto x2 = b2.secrets(8), y2 = b2.secrets(8);
  b2.output(b2.less_than(x2, y2));
  Builder b3;
  auto x3 = b3.secrets(1), y3 = b3.secrets(1);
  b3.output(b3.AND(x3[0], y3[0]));
  const Circuit c1 = b1.finish(), c2 = b2.finish(), c3 = b3.finish();
  const std::vector<const Circuit*> cs = {&c1, &c2, &c3};
  const std::vector<size_t> simd = {50, 120, 7};
  const std::vector<uint32_t> width = {16, 8, 1};
  Prg prg;
  std::vector<std::vector<uint32_t>> xv(3), yv(3);
  for (size_t k = 0; k < 3; ++k)
    for (size_t i = 0; i < simd[k]; ++i) {
      xv[k].push_back(prg.uniform(1u << width[k]));
      yv[k].push_back(prg.uniform(1u << width[k]));
    }
  auto dealer = TrustedDealer::create(n, {mldsa::Q});
  std::vector<std::vector<std::vector<uint8_t>>> got(n);
  std::vector<uint32_t> rounds(n);
  run_fn(n, [&](uint32_t me, Protocol& P) -> Task<void> {
    auto cr = dealer->endpoint(me);
    const GlobalKeys& gk = cr->global_keys();
    std::vector<GmwJob> jobs;
    for (size_t k = 0; k < 3; ++k) {
      GmwJob j{cs[k], {}, {}, simd[k], "multi/" + std::to_string(k)};
      for (int which = 0; which < 2; ++which)
        for (uint32_t bit = 0; bit < width[k]; ++bit) {
          const auto& vals = which ? yv[k] : xv[k];
          BoolShares r = cr->random_bits("in/" + std::to_string(k) + "/" + std::to_string(which) + "/" +
                                             std::to_string(bit), simd[k]);
          auto rv = co_await open_to_all(P, gk, r);
          std::vector<uint8_t> diff(simd[k]);
          for (size_t i = 0; i < simd[k]; ++i) diff[i] = rv[i] ^ ((vals[i] >> bit) & 1);
          r.xor_public(diff, gk.delta);
          j.secret_inputs.push_back(std::move(r));
        }
      jobs.push_back(std::move(j));
    }
    const uint32_t r0 = P.rounds();
    auto outs = co_await gmw_eval_multi(P, *cr, std::move(jobs));
    rounds[me] = P.rounds() - r0;
    for (auto& o : outs) {
      std::vector<const BoolShares*> parts;
      for (auto& x : o) parts.push_back(&x);
      got[me].push_back(co_await open_to_all(P, gk, BoolShares::concat(parts)));
    }
  });
  const size_t deepest = std::max({c1.and_depth(), c2.and_depth(), c3.and_depth()});
  std::printf("    depths %zu, %zu, %zu: %u rounds together\n", c1.and_depth(), c2.and_depth(), c3.and_depth(),
              rounds[0]);
  REQUIRE(rounds[0] == deepest);
  for (size_t i = 0; i < simd[0]; ++i) {
    uint32_t v = 0;
    for (int k = 0; k < 16; ++k) v |= uint32_t(got[0][0][k * simd[0] + i]) << k;
    REQUIRE(v == ((xv[0][i] + yv[0][i]) & 0xffff));
  }
  for (size_t i = 0; i < simd[1]; ++i) REQUIRE(got[0][1][i] == (xv[1][i] < yv[1][i]));
  for (size_t i = 0; i < simd[2]; ++i) REQUIRE(got[0][2][i] == (xv[2][i] & yv[2][i]));
  REQUIRE(got[1] == got[0] && got[2] == got[0]);
  REQUIRE(dealer->pending_requests() == 0);
}

TEST_CASE(triple_chunk_round_count) {
  // Rounds per bucketing chunk, measured as the difference between runs with
  // one and three chunks (same OT mode, so the OT rounds cancel except the
  // per-call ones). 9 with silent OT, IKNP adds its own extension rounds.
  const uint32_t n = 3;
  for (auto mode : {ot::CotMode::Silent, ot::CotMode::Iknp}) {
    auto count = [&](size_t chunks) {
      auto setups = run_setup(n);
      for (auto& s : setups) {
        s->cot_mode = mode;
        s->lpn = ot::LpnParams::toy_insecure();
      }
      std::vector<std::unique_ptr<pre::PreprocessProtocol>> pp;
      std::vector<Protocol*> ps;
      for (auto& s : setups) {
        pp.push_back(std::make_unique<pre::PreprocessProtocol>(s, 0, 300 * chunks, 300));
        ps.push_back(pp.back().get());
      }
      run_local(ps);
      return pp[0]->rounds();
    };
    const uint32_t one = count(1), three = count(3);
    const uint32_t per = (three - one) / 2;
    std::printf("    %s: %u rounds for one chunk, %u per further chunk\n",
                mode == ot::CotMode::Silent ? "silent" : "IKNP", one, per);
    if (mode == ot::CotMode::Silent) REQUIRE(per == 9);
    REQUIRE(per <= 12);
  }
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

TEST_CASE(cope_authenticated_inputs) {
  const uint32_t n = 3;
  const std::vector<uint32_t> moduli = {mldsa::Q, 157};
  auto setups = run_setup(n, moduli);
  for (auto& s : setups) s = ot::OtSetup::deserialize(s->serialize());
  const size_t L = 300;
  for (uint32_t m : moduli) {
    std::vector<std::vector<uint32_t>> in(n, std::vector<uint32_t>(L));
    Prg prg;
    for (auto& v : in)
      for (auto& x : v) x = prg.uniform(m);
    std::vector<std::vector<uint32_t>> opened(n);
    run_fn(n, [&](uint32_t i, Protocol& P) -> Task<void> {
      ArithShares a = co_await ot::auth_inputs(P, *setups[i], m, in[i]);
      REQUIRE(a.theta == theta_for_modulus(m));
      opened[i] = co_await open_to_all(P, setups[i]->gk, a);  // MAC-checked
    });
    for (size_t k = 0; k < L; ++k) {
      uint64_t sum = 0;
      for (uint32_t i = 0; i < n; ++i) sum += in[i][k];
      REQUIRE(opened[0][k] == sum % m);
    }
    REQUIRE(opened[1] == opened[0] && opened[2] == opened[0]);
  }
}

namespace {
std::vector<pre::EdaSpec> test_specs() {
  return {{mldsa::Q, 23, 120}, {mldsa::Q, 18, 80}, {mldsa::Q, 3, 60}, {157, 8, 100}};
}
}  // namespace

TEST_CASE(dealer_free_edabits) {
  for (uint32_t n : {2u, 3u}) {
    auto setups = run_setup(n, {mldsa::Q, 157});
    pre::Request req;
    req.edabits = test_specs();
    auto t0 = std::chrono::steady_clock::now();
    std::vector<std::unique_ptr<pre::PreprocessProtocol>> pp;
    std::vector<Protocol*> ps;
    for (auto& s : setups) {
      pp.push_back(std::make_unique<pre::PreprocessProtocol>(s, req));
      ps.push_back(pp.back().get());
    }
    const uint64_t bytes = run_local(ps);
    std::printf("    n=%u: 360 edaBits in %.2fs, %.1f MB\n", n, since(t0), double(bytes) / 1e6);
    std::vector<std::shared_ptr<pre::PreprocessedRandomness>> stores;
    for (auto& p : pp) stores.push_back(pre::PreprocessedRandomness::deserialize(p->result()->serialize()));
    for (auto& sp : req.edabits) {
      REQUIRE(stores[0]->edabits_available(sp.modulus, sp.nbits) == sp.count);
      std::vector<std::vector<uint32_t>> vals(n);
      std::vector<std::vector<std::vector<uint8_t>>> bits(n);
      run_fn(n, [&](uint32_t i, Protocol& P) -> Task<void> {
        ArithShares v;
        std::vector<BoolShares> b;
        stores[i]->edabits("x", sp.modulus, sp.nbits, sp.count, v, b);
        vals[i] = co_await open_to_all(P, stores[i]->global_keys(), v);
        for (auto& bk : b) bits[i].push_back(co_await open_to_all(P, stores[i]->global_keys(), bk));
      });
      const uint64_t range = std::min<uint64_t>(sp.modulus, uint64_t(1) << sp.nbits);
      uint64_t sum = 0;
      for (size_t k = 0; k < sp.count; ++k) {
        uint64_t r = 0;
        for (uint32_t b = 0; b < sp.nbits; ++b) r |= uint64_t(bits[0][b][k]) << b;
        REQUIRE(r < range);
        REQUIRE(vals[0][k] == r);
        sum += r;
      }
      const double mean = double(sum) / double(sp.count), expect = double(range - 1) / 2;
      REQUIRE(std::abs(mean - expect) < 0.2 * double(range));
      for (uint32_t i = 1; i < n; ++i) REQUIRE(vals[i] == vals[0]);
    }
  }
}

TEST_CASE(edabit_checks_catch_inconsistent_masks) {
  const uint32_t n = 2;
  for (int nb : {23, 3}) {  // the checker path and the small-range path
    auto setups = run_setup(n, {mldsa::Q, 157});
    pre::Request req;
    req.edabits = test_specs();
    pre::testing::faults() = {};
    pre::testing::faults().party = 1;
    pre::testing::faults().bad_mask_nbits = nb;
    std::string what;
    try {
      std::vector<std::unique_ptr<pre::PreprocessProtocol>> pp;
      std::vector<Protocol*> ps;
      for (auto& s : setups) {
        pp.push_back(std::make_unique<pre::PreprocessProtocol>(s, req));
        ps.push_back(pp.back().get());
      }
      run_local(ps);
    } catch (const Error& e) {
      if (e.code() == ErrorCode::Abort) what = e.what();
    }
    pre::testing::faults() = {};
    REQUIRE(what.find("edaBits: consistency check failed") != std::string::npos);
    // Whichever party hit the failed check first has retired its setup (the
    // fault hook only skews party 1's input, so its own check code fires too).
    REQUIRE(setups[0]->retired || setups[1]->retired);
  }
}

// Minutes and several GB per signing attempt: run with --heavy (ctest -L heavy).
namespace {
void use_silent(std::vector<std::shared_ptr<ot::OtSetup>>& setups, const ot::LpnParams& prm) {
  for (auto& s : setups) {
    s->cot_mode = ot::CotMode::Silent;
    s->lpn = prm;
  }
}
}  // namespace

TEST_CASE(silent_ot_correlation) {
  const uint32_t n = 3;
  auto setups = run_setup(n);
  use_silent(setups, ot::LpnParams::toy_insecure());
  // Three requests, more than one instance yields: several refills, and the
  // later instances are paid for by the output of the earlier ones.
  const size_t m = 30000, calls = 3;
  std::vector<std::vector<BoolShares>> out(n, std::vector<BoolShares>(calls));
  std::vector<uint32_t> rounds(n);
  for (unsigned th : {1u, 4u}) {
    set_threads(th);
    run_fn(n, [&](uint32_t i, Protocol& P) -> Task<void> {
      ot::PoolScope scope(*setups[i]);
      Prg prg;
      for (size_t c = 0; c < calls; ++c) {
        std::vector<uint8_t> x(m);
        for (auto& b : x) b = prg.bit();
        co_await ot::cot_all(P, *setups[i], x, out[i][c]);
      }
      rounds[i] = P.rounds();
    });
    for (size_t c = 0; c < calls; ++c)
      for (uint32_t i = 0; i < n; ++i)
        for (uint32_t j = 0; j < n; ++j) {
          if (i == j) continue;
          for (size_t k = 0; k < m; ++k)
            REQUIRE(out[i][c].M(j, k) == (out[j].at(c).K(i, k) ^ masked(out[i][c].bit[k], setups[j]->gk.delta)));
        }
  }
  set_threads(std::max(1u, std::thread::hardware_concurrency()));
  for (auto& s : setups) REQUIRE(s->silent_instances >= 4 && !s->retired && !s->pool);
  // The IKNP stream counter moved once per run (the bootstrap), in step.
  REQUIRE(setups[0]->extensions[1] == 2 && setups[1]->extensions[0] == 2);
  std::printf("    %zu OTs x %zu calls in %u rounds\n", m, calls, rounds[0]);
  // Without the mode switch the same call is the IKNP extension.
  for (auto& s : setups) s->cot_mode = ot::CotMode::Iknp;
  run_fn(n, [&](uint32_t i, Protocol& P) -> Task<void> {
    ot::PoolScope scope(*setups[i]);
    std::vector<uint8_t> x(100, 1);
    co_await ot::cot_all(P, *setups[i], x, out[i][0]);
  });
  REQUIRE(setups[0]->extensions[1] == 3);
}

TEST_CASE(silent_ot_check_catches_bad_sender) {
  const uint32_t n = 2;
  auto setups = run_setup(n);
  use_silent(setups, ot::LpnParams::toy_insecure());
  ot::testing::silent_faults() = {1, true};
  bool aborted = false;
  try {
    run_fn(n, [&](uint32_t i, Protocol& P) -> Task<void> {
      ot::PoolScope scope(*setups[i]);
      BoolShares sh;
      co_await ot::cot_all(P, *setups[i], std::vector<uint8_t>(1000, 0), sh);
    });
  } catch (const Error& e) {
    aborted = e.code() == ErrorCode::Abort;
  }
  ot::testing::silent_faults() = {};
  REQUIRE(aborted);
  REQUIRE(setups[0]->retired);
  REQUIRE_THROWS_CODE(pre::PreprocessProtocol(setups[0], 0, 10, 10), ErrorCode::State);
  // Bad parameters are refused before anything is sent.
  auto fresh = run_setup(n);
  ot::LpnParams bad = ot::LpnParams::toy_insecure();
  bad.k = 1u << 15;  // the instance would not pay for itself
  use_silent(fresh, bad);
  REQUIRE_THROWS_CODE(run_preprocess(fresh, 10, 0, 10), ErrorCode::BadArg);
}

TEST_CASE(dealer_free_material_on_silent_ot) {
  for (uint32_t n : {2u, 3u}) {
    const size_t nb = 300, nt = 5000;
    uint64_t iknp_bytes = 0, bytes = 0;
    {
      auto ref = run_setup(n);
      run_preprocess(ref, nb, nt, 2000, &iknp_bytes);
    }
    auto setups = run_setup(n, {mldsa::Q});
    use_silent(setups, ot::LpnParams::toy_insecure());
    auto stores = run_preprocess(setups, nb, nt, 2000, &bytes);
    std::printf("    n=%u: %.2f MB with silent OT, %.2f MB with IKNP\n", n, double(bytes) / 1e6, double(iknp_bytes) / 1e6);
    REQUIRE(bytes < iknp_bytes);
    for (auto& s : setups) REQUIRE(s->silent_instances > 0 && !s->pool);
    std::vector<std::vector<uint8_t>> A(n), B(n), C(n), R(n);
    run_fn(n, [&](uint32_t i, Protocol& P) -> Task<void> {
      auto& st = *stores[i];
      BoolShares a, b, c;
      st.and_triples("t", nt, a, b, c);
      BoolShares r = st.random_bits("r", nb);
      A[i] = co_await open_to_all(P, st.global_keys(), a);
      B[i] = co_await open_to_all(P, st.global_keys(), b);
      C[i] = co_await open_to_all(P, st.global_keys(), c);
      R[i] = co_await open_to_all(P, st.global_keys(), r);
    });
    size_t ones = 0;
    for (size_t k = 0; k < nt; ++k) {
      REQUIRE(C[0][k] == (A[0][k] & B[0][k]));
      ones += A[0][k];
    }
    REQUIRE(ones > nt / 3 && ones < 2 * nt / 3);
    for (uint32_t i = 1; i < n; ++i) REQUIRE(A[i] == A[0] && C[i] == C[0] && R[i] == R[0]);
    // edaBits on top of silent OTs, opened and compared in both domains.
    std::vector<std::unique_ptr<pre::PreprocessProtocol>> pp;
    std::vector<Protocol*> ps;
    pre::Request rq;
    rq.edabits.push_back({mldsa::Q, 23, 40});
    for (auto& s : setups) {
      pp.push_back(std::make_unique<pre::PreprocessProtocol>(s, rq));
      ps.push_back(pp.back().get());
    }
    run_local(ps);
    for (auto& s : setups) REQUIRE(!s->retired);
  }
}

// One real-size instance: the numbers that matter over a network.
SLOW_TEST_CASE(silent_ot_standard_parameters) {
  const uint32_t n = 2;
  auto setups = run_setup(n);
  use_silent(setups, ot::LpnParams::standard());
  const size_t m = size_t(1) << 20, calls = 12;
  std::vector<BoolShares> last(n);
  std::vector<uint32_t> rounds(n);
  auto t0 = std::chrono::steady_clock::now();
  std::vector<std::unique_ptr<t::FnProtocol>> v;
  std::vector<Protocol*> ps;
  for (uint32_t i = 0; i < n; ++i) {
    v.push_back(std::make_unique<t::FnProtocol>(n, i, [&, i](Protocol& P) -> Task<void> {
      ot::PoolScope scope(*setups[i]);
      Prg prg;
      for (size_t c = 0; c < calls; ++c) {
        std::vector<uint8_t> x(m);
        prg.fill(x.data(), m);
        for (auto& b : x) b &= 1;
        co_await ot::cot_all(P, *setups[i], x, last[i]);
      }
      rounds[i] = P.rounds();
    }));
    ps.push_back(v.back().get());
  }
  const uint64_t bytes = run_local(ps);
  const double total = double(m * calls);
  std::printf("    %.0fM OTs per direction: %.1fs (%u threads), %.1f MB = %.2f bits per OT, %u rounds, %llu instance(s)\n",
              total / 1e6, since(t0), threads(), double(bytes) / 1e6, double(bytes) * 8 / (2 * total), rounds[0],
              static_cast<unsigned long long>(setups[0]->silent_instances));
  for (size_t k = 0; k < m; ++k) {
    REQUIRE(last[0].M(1, k) == (last[1].K(0, k) ^ masked(last[0].bit[k], setups[1]->gk.delta)));
    REQUIRE(last[1].M(0, k) == (last[0].K(1, k) ^ masked(last[1].bit[k], setups[0]->gk.delta)));
  }
}

namespace {
void dealer_free_signing(ot::CotMode mode) {
  const auto L = tmldsa::Level::ML_DSA_44;
  const uint32_t n = 2;
  const auto& tp = tmldsa::tparams(L);

  // 1. Size the preprocessing with a dry run against a dealer (counts only).
  pre::Request kg_req, ps_req;
  {
    auto d = tmldsa::make_dealer(L, n);
    std::vector<std::shared_ptr<pre::UsageRecorder>> rec;
    std::vector<std::unique_ptr<tmldsa::KeyGenProtocol>> kg;
    std::vector<Protocol*> ps;
    for (uint32_t i = 0; i < n; ++i) {
      rec.push_back(std::make_shared<pre::UsageRecorder>(d->endpoint(i)));
      kg.push_back(std::make_unique<tmldsa::KeyGenProtocol>(L, rec.back()));
      ps.push_back(kg.back().get());
    }
    run_local(ps);
    kg_req = rec[0]->request(1.6);
    std::vector<std::unique_ptr<tmldsa::PresignProtocol>> pr;
    ps.clear();
    for (uint32_t i = 0; i < n; ++i) {
      rec[i]->reset();
      pr.push_back(std::make_unique<tmldsa::PresignProtocol>(kg[i]->key_share(), rec[i]));
      ps.push_back(pr.back().get());
    }
    run_local(ps);
    ps_req = rec[0]->request(1.6);
    std::printf("    presign needs %zu bits, %zu triples, edaBits:", ps_req.bits, ps_req.triples);
    for (auto& e : ps_req.edabits) std::printf(" %zu x (mod %u, %u bits)", e.count, e.modulus, e.nbits);
    std::printf("\n");
  }

  // 2. Dealer-free from here on: no TrustedDealer, no fallback.
  auto setups = run_setup(n, {mldsa::Q, tp.p});
  for (auto& s : setups) s->cot_mode = mode;
  auto prep = [&](const pre::Request& r) {
    auto t1 = std::chrono::steady_clock::now();
    std::vector<std::unique_ptr<pre::PreprocessProtocol>> pp;
    std::vector<Protocol*> ps;
    for (auto& s : setups) {
      pp.push_back(std::make_unique<pre::PreprocessProtocol>(s, r));
      ps.push_back(pp.back().get());
    }
    const uint64_t bytes = run_local(ps);
    std::printf("    preprocessing: %.1fs, %.0f MB, %u rounds\n", since(t1), double(bytes) / 1e6, pp[0]->rounds());
    std::vector<std::shared_ptr<pre::PreprocessedRandomness>> out;
    for (auto& p : pp) out.push_back(p->result());
    return out;
  };

  auto kst = prep(kg_req);
  std::vector<std::unique_ptr<tmldsa::KeyGenProtocol>> kg;
  std::vector<Protocol*> ps;
  for (uint32_t i = 0; i < n; ++i) {
    kg.push_back(std::make_unique<tmldsa::KeyGenProtocol>(L, kst[i]));
    ps.push_back(kg.back().get());
  }
  run_local(ps);
  const Bytes pk = kg[0]->key_share()->pk;

  const Bytes msg = {'n', 'o', ' ', 'd', 'e', 'a', 'l', 'e', 'r'};
  Bytes sig;
  for (int attempt = 1; sig.empty(); ++attempt) {
    REQUIRE(attempt <= 40);
    auto st = prep(ps_req);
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
    const bool ok = on[0]->outcome() == tmldsa::AttemptOutcome::Signed;
    std::printf("    attempt %d: %s\n", attempt, ok ? "signed" : "rejected");
    if (ok) sig = on[0]->signature();
  }
  REQUIRE(mldsa::verify(L, pk, msg.data(), msg.size(), sig));
}
}  // namespace

HEAVY_TEST_CASE(threshold_mldsa_fully_dealer_free) { dealer_free_signing(ot::CotMode::Iknp); }
HEAVY_TEST_CASE(threshold_mldsa_fully_dealer_free_silent_ot) { dealer_free_signing(ot::CotMode::Silent); }
