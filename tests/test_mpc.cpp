// Tests of authenticated openings, GMW and garbling across in-memory parties.
#include "test.h"

using namespace pqc_mpc;

namespace {

std::vector<std::unique_ptr<t::FnProtocol>> make_parties(uint32_t n, t::FnProtocol::Fn (*mk)(uint32_t, void*), void* ctx) {
  std::vector<std::unique_ptr<t::FnProtocol>> v;
  for (uint32_t i = 0; i < n; ++i) v.push_back(std::make_unique<t::FnProtocol>(n, i, mk(i, ctx)));
  return v;
}

std::vector<Protocol*> raw(const std::vector<std::unique_ptr<t::FnProtocol>>& v) {
  std::vector<Protocol*> r;
  for (auto& p : v) r.push_back(p.get());
  return r;
}

}  // namespace

TEST_CASE(open_bits_and_arith_detects_tampering) {
  for (int tamper = 0; tamper < 3; ++tamper) {
    const uint32_t n = 3;
    auto dealer = TrustedDealer::create(n, {mldsa::Q});
    struct Ctx {
      std::shared_ptr<TrustedDealer> d;
      int tamper;
      std::vector<std::vector<uint8_t>> bits;
      std::vector<std::vector<uint32_t>> vals;
    } ctx{dealer, tamper, std::vector<std::vector<uint8_t>>(n), std::vector<std::vector<uint32_t>>(n)};
    auto parties = make_parties(
        n,
        [](uint32_t i, void* p) -> t::FnProtocol::Fn {
          auto* c = static_cast<Ctx*>(p);
          return [c, i](Protocol& P) -> Task<void> {
            auto cr = c->d->endpoint(i);
            BoolShares b = cr->random_bits("b", 64);
            ArithShares a;
            std::vector<BoolShares> bits;
            cr->edabits("e", mldsa::Q, 23, 32, a, bits);
            if (i == 2 && c->tamper == 1) b.bit[5] ^= 1;
            if (i == 2 && c->tamper == 2) a.val[7] = (a.val[7] + 1) % mldsa::Q;
            c->bits[i] = co_await open_to_all(P, cr->global_keys(), b);
            c->vals[i] = co_await open_to_all(P, cr->global_keys(), a);
            // edaBit consistency: the opened bits recompose the opened value.
            std::vector<uint32_t> recon(32, 0);
            for (uint32_t k = 0; k < 23; ++k) {
              auto v = co_await open_to_all(P, cr->global_keys(), bits[k]);
              for (int x = 0; x < 32; ++x) recon[x] |= uint32_t(v[x]) << k;
            }
            check(recon == c->vals[i], ErrorCode::State, "edaBit mismatch");
          };
        },
        &ctx);
    if (tamper == 0) {
      run_local(raw(parties));
      REQUIRE(ctx.bits[0] == ctx.bits[1] && ctx.bits[1] == ctx.bits[2]);
      REQUIRE(ctx.vals[0] == ctx.vals[2]);
    } else {
      REQUIRE_THROWS_CODE(run_local(raw(parties)), ErrorCode::Abort);
    }
  }
}

TEST_CASE(gmw_matches_plaintext) {
  const uint32_t n = 3;
  const size_t C = 200;
  Builder B;
  auto a = B.secrets(16), b = B.secrets(16), pb = B.pubs(16);
  Builder::W br;
  auto s = B.add(a, B.add(b, pb, 16), 16);
  auto d = B.sub(a, b, 16, &br);
  B.output(B.mux(br, s, d));
  B.output(B.less_than(a, pb));
  B.output(B.AND(a[0], pb[3]));
  const Circuit c = B.finish();

  Prg prg;
  std::vector<uint32_t> av(C), bv(C), pv(C);
  for (size_t i = 0; i < C; ++i) {
    av[i] = prg.uniform(65536);
    bv[i] = prg.uniform(65536);
    pv[i] = prg.uniform(65536);
  }
  auto dealer = TrustedDealer::create(n, {mldsa::Q});
  struct Ctx {
    std::shared_ptr<TrustedDealer> d;
    const Circuit* c;
    std::vector<uint32_t>*av, *bv, *pv;
    std::vector<std::vector<uint8_t>> out;
  } ctx{dealer, &c, &av, &bv, &pv, {}};
  ctx.out.assign(n, {});
  auto parties = make_parties(
      n,
      [](uint32_t i, void* p) -> t::FnProtocol::Fn {
        auto* x = static_cast<Ctx*>(p);
        return [x, i](Protocol& P) -> Task<void> {
          auto cr = x->d->endpoint(i);
          const size_t C = x->av->size();
          // Share the inputs: each bit as a dealer edaBit-like sharing is not
          // needed; use random bits masked by an opened difference instead.
          std::vector<BoolShares> sec;
          for (int which = 0; which < 2; ++which) {
            const auto& vals = which ? *x->bv : *x->av;
            for (int k = 0; k < 16; ++k) {
              BoolShares r = cr->random_bits("in/" + std::to_string(which) + "/" + std::to_string(k), C);
              auto rv = co_await open_to_all(P, cr->global_keys(), r);
              std::vector<uint8_t> diff(C);
              for (size_t j = 0; j < C; ++j) diff[j] = rv[j] ^ ((vals[j] >> k) & 1);
              r.xor_public(diff, cr->global_keys().delta);
              sec.push_back(std::move(r));
            }
          }
          std::vector<std::vector<uint8_t>> pub(16, std::vector<uint8_t>(C));
          for (int k = 0; k < 16; ++k)
            for (size_t j = 0; j < C; ++j) pub[k][j] = ((*x->pv)[j] >> k) & 1;
          auto outs = co_await gmw_eval(P, *cr, "gmw", *x->c, std::move(sec), std::move(pub), C);
          std::vector<const BoolShares*> parts;
          for (auto& o : outs) parts.push_back(&o);
          x->out[i] = co_await open_to_all(P, cr->global_keys(), BoolShares::concat(parts));
        };
      },
      &ctx);
  run_local(raw(parties));
  for (size_t j = 0; j < C; ++j) {
    uint32_t s = (av[j] + bv[j] + pv[j]) & 0xffff, d = (av[j] - bv[j]) & 0xffff;
    uint32_t expect = av[j] < bv[j] ? s : d, got = 0;
    for (int k = 0; k < 16; ++k) got |= uint32_t(ctx.out[0][k * C + j]) << k;
    REQUIRE(got == expect);
    REQUIRE(ctx.out[0][16 * C + j] == (av[j] < pv[j]));
    REQUIRE(ctx.out[0][17 * C + j] == ((av[j] & 1) & ((pv[j] >> 3) & 1)));
  }
  REQUIRE(ctx.out[1] == ctx.out[0] && ctx.out[2] == ctx.out[0]);
  REQUIRE(dealer->pending_requests() == 0);
}

namespace {
struct GcCtx {
  std::shared_ptr<TrustedDealer> d;
  std::shared_ptr<const Circuit> c;
  std::vector<uint8_t> sec_vals, pub_vals;
  int tamper = 0;
  int result = -1;
};

t::FnProtocol::Fn gc_party(uint32_t i, void* p) {
  auto* x = static_cast<GcCtx*>(p);
  return [x, i](Protocol& P) -> Task<void> {
    auto cr = x->d->endpoint(i);
    const GlobalKeys& gk = cr->global_keys();
    const size_t ns = x->sec_vals.size();
    BoolShares r = cr->random_bits("sec", ns);
    auto rv = co_await open_to_all(P, gk, r);
    std::vector<uint8_t> diff(ns);
    for (size_t j = 0; j < ns; ++j) diff[j] = rv[j] ^ x->sec_vals[j];
    r.xor_public(diff, gk.delta);
    GarbledCircuit gc;
    co_await garble_offline(P, *cr, "gc", x->c, r, gc);
    if (i == 0 && x->tamper == 1) {
      // Corrupt the MAC field of all four rows of garbler 1's first AND gate.
      const size_t row_len = 1 + size_t(P.parties()) * kBlockBytes;
      for (size_t row = 0; row < 4; ++row) gc.tables[1][row * row_len + 7] ^= 0x40;
    }
    std::vector<Writer> w(P.parties());
    if (i != 0) w[0].bytes(garbler_public_labels(gc, gk, x->pub_vals));
    auto in = co_await P.exchange(make_outbox(w, i ? P.only(0) : P.nobody()), i ? P.nobody() : P.everyone_else());
    if (i == 0) {
      std::vector<Bytes> labels(P.parties());
      for (uint32_t j = 1; j < P.parties(); ++j) {
        Reader rd(in[j]);
        labels[j] = rd.bytes();
      }
      auto out = garbled_evaluate(gc, gk, x->pub_vals, labels);
      x->result = out.value;
    }
  };
}
}  // namespace

TEST_CASE(garbled_circuit_matches_plaintext) {
  // Comparator + AND tree, the shape of C_post.
  const size_t coeffs = 20, b = 8;
  Builder B;
  std::vector<Builder::Bits> M(coeffs), D(coeffs);
  for (auto& m : M) m = B.secrets(b);
  for (auto& d : D) d = B.pubs(b);
  std::vector<Builder::W> r;
  for (size_t i = 0; i < coeffs; ++i) r.push_back(B.XOR(B.less_than(M[i], D[i]), M[i][1]));
  while (r.size() > 1) {
    std::vector<Builder::W> nr;
    for (size_t i = 0; i + 1 < r.size(); i += 2) nr.push_back(B.AND(r[i], r[i + 1]));
    if (r.size() % 2) nr.push_back(r.back());
    r.swap(nr);
  }
  B.output(r[0]);
  auto circ = std::make_shared<const Circuit>(B.finish());

  Prg prg;
  for (uint32_t n : {2u, 3u, 4u}) {
    for (int iter = 0; iter < 6; ++iter) {
      GcCtx ctx;
      ctx.d = TrustedDealer::create(n, {mldsa::Q});
      ctx.c = circ;
      std::vector<uint32_t> mv(coeffs), dv(coeffs);
      bool expect = true;
      for (size_t i = 0; i < coeffs; ++i) {
        // Bias toward r_i = 1 so both outputs occur.
        mv[i] = prg.uniform(256);
        dv[i] = prg.uniform(256);
        bool ri = (mv[i] < dv[i]) ^ ((mv[i] >> 1) & 1);
        if (iter % 2 == 0 && !ri) {
          mv[i] ^= 2;
          ri = !ri;
        }
        expect = expect && ri;
        for (size_t k = 0; k < b; ++k) ctx.sec_vals.push_back((mv[i] >> k) & 1);
      }
      for (size_t i = 0; i < coeffs; ++i)
        for (size_t k = 0; k < b; ++k) ctx.pub_vals.push_back((dv[i] >> k) & 1);
      std::vector<std::unique_ptr<t::FnProtocol>> parties;
      for (uint32_t i = 0; i < n; ++i) parties.push_back(std::make_unique<t::FnProtocol>(n, i, gc_party(i, &ctx)));
      std::vector<Protocol*> ps;
      for (auto& p : parties) ps.push_back(p.get());
      run_local(ps);
      REQUIRE(ctx.result == int(expect));
    }
  }
  // A corrupted garbled table is detected by the evaluator's MAC check.
  int detected = 0;
  for (int iter = 0; iter < 4; ++iter) {
    GcCtx ctx;
    ctx.d = TrustedDealer::create(3, {mldsa::Q});
    ctx.c = circ;
    ctx.tamper = 1;
    ctx.sec_vals.assign(coeffs * b, 0);
    ctx.pub_vals.assign(coeffs * b, 1);
    std::vector<std::unique_ptr<t::FnProtocol>> parties;
    for (uint32_t i = 0; i < 3; ++i) parties.push_back(std::make_unique<t::FnProtocol>(3, i, gc_party(i, &ctx)));
    std::vector<Protocol*> ps;
    for (auto& p : parties) ps.push_back(p.get());
    try {
      run_local(ps);
    } catch (const Error& e) {
      if (e.code() == ErrorCode::Abort) ++detected;
    }
  }
  REQUIRE(detected == 4);
}
