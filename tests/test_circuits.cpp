// Plaintext (bitsliced) checks of the circuits against their specification.
#include "test.h"

using namespace pqc_mpc;
using namespace pqc_mpc::tmldsa;

namespace {

// Packs up to 64 instance values into bit-plane words.
std::vector<uint64_t> planes(const std::vector<uint64_t>& vals, size_t bits) {
  std::vector<uint64_t> p(bits, 0);
  for (size_t i = 0; i < vals.size(); ++i)
    for (size_t k = 0; k < bits; ++k) p[k] |= ((vals[i] >> k) & 1) << i;
  return p;
}
uint64_t get(const std::vector<uint64_t>& out, size_t start, size_t bits, size_t inst) {
  uint64_t v = 0;
  for (size_t k = 0; k < bits; ++k) v |= ((out[start + k] >> inst) & 1) << k;
  return v;
}
void append(std::vector<uint64_t>& dst, const std::vector<uint64_t>& src) { dst.insert(dst.end(), src.begin(), src.end()); }

}  // namespace

TEST_CASE(gadgets_add_sub_lt) {
  Builder B;
  auto a = B.secrets(12), b = B.secrets(12);
  Builder::W co, br;
  B.output(B.add(a, b, 12, Builder::ZERO, &co));
  B.output(co);
  B.output(B.sub(a, b, 12, &br));
  B.output(br);
  B.output(B.less_than(a, b));
  B.output(B.geq_const(a, 1000));
  Circuit c = B.finish();
  Prg prg;
  for (int iter = 0; iter < 200; ++iter) {
    std::vector<uint64_t> av(64), bv(64);
    for (int i = 0; i < 64; ++i) {
      av[i] = prg.uniform(4096);
      bv[i] = prg.uniform(4096);
    }
    if (iter == 0) av[0] = bv[0] = 4095, av[1] = 1000, av[2] = 999;
    auto in = planes(av, 12);
    append(in, planes(bv, 12));
    auto out = eval_plain(c, in, {});
    for (int i = 0; i < 64; ++i) {
      REQUIRE(get(out, 0, 12, i) == ((av[i] + bv[i]) & 4095));
      REQUIRE(get(out, 12, 1, i) == ((av[i] + bv[i]) >> 12));
      REQUIRE(get(out, 13, 12, i) == ((av[i] - bv[i]) & 4095));
      REQUIRE(get(out, 25, 1, i) == (av[i] < bv[i]));
      REQUIRE(get(out, 26, 1, i) == (av[i] < bv[i]));
      REQUIRE(get(out, 27, 1, i) == (av[i] >= 1000));
    }
  }
}

// Exhaustive over every w in [0, q): the C_pre_w core computes HighBits(w)
// and u = gamma2 - LowBits(w) from a masked input R_w + delta_w.
TEST_CASE(cpre_w_decompose_exhaustive) {
  for (auto L : {Level::ML_DSA_44, Level::ML_DSA_65}) {
    const auto& tp = tparams(L);
    const auto& P = *tp.P;
    Circuit c = build_cpre_w_debug(tp);
    Prg prg;
    std::vector<uint64_t> rw(64), dw(64), wv(64);
    for (int64_t base = 0; base < mldsa::Q; base += 64) {
      size_t cnt = size_t(std::min<int64_t>(64, mldsa::Q - base));
      for (size_t i = 0; i < 64; ++i) {
        wv[i] = uint64_t(base + int64_t(i < cnt ? i : 0));
        rw[i] = prg.uniform(mldsa::Q);
        dw[i] = (wv[i] + mldsa::Q - rw[i]) % mldsa::Q;
      }
      auto out = eval_plain(c, planes(rw, tp.aq), planes(dw, tp.aq));
      for (size_t i = 0; i < cnt; ++i) {
        int32_t r1, r0;
        mldsa::decompose(int32_t(wv[i]), P.gamma2, r1, r0);
        if (get(out, 0, tp.aw, i) != uint64_t(r1) || get(out, tp.aw, tp.w0bits, i) != uint64_t(P.gamma2 - r0)) {
          std::printf("    level %d w=%llu\n", int(L), (unsigned long long)wv[i]);
          REQUIRE(false);
        }
      }
    }
  }
}

namespace {
// Lemma 1 / Theorem 1 check for one bound gamma using the M,K circuit.
void check_shift_compare(const TParams& tp, uint32_t ubits, uint64_t gamma, uint64_t umax) {
  const uint64_t beta = tp.P->beta, p = tp.p;
  Circuit c = build_mk_debug(tp, ubits, gamma);
  Prg prg;
  std::vector<uint64_t> us;
  for (uint64_t u = 0; u <= std::min<uint64_t>(umax, 4 * beta + 4); ++u) us.push_back(u);
  for (uint64_t u = umax - std::min<uint64_t>(umax, 4 * beta + 4); u <= umax; ++u) us.push_back(u);
  for (int i = 0; i < 3000; ++i) us.push_back(prg.uniform(uint32_t(umax + 1)));
  for (size_t s = 0; s < us.size(); s += 64) {
    size_t cnt = std::min<size_t>(64, us.size() - s);
    std::vector<uint64_t> uv(64, 0), R(64, 0), Bv(64, 0);
    for (size_t i = 0; i < cnt; ++i) {
      uv[i] = us[s + i];
      R[i] = prg.uniform(uint32_t(p));
      Bv[i] = prg.bit();
    }
    auto in = planes(uv, ubits);
    append(in, planes(R, tp.b));
    append(in, planes(Bv, 1));
    auto out = eval_plain(c, in, {});
    for (size_t i = 0; i < cnt; ++i) {
      const uint64_t M = get(out, 0, tp.b, i), K = get(out, tp.b, 1, i);
      REQUIRE(M < p);
      for (uint64_t v = 0; v <= 2 * beta; ++v) {
        const uint64_t delta = (R[i] + p - v) % p;
        const uint64_t eps = (v & 1) ^ Bv[i];
        const uint64_t r = eps ^ K ^ (delta & 1) ^ (M < delta ? 1 : 0);
        const uint64_t expect = (2 * beta < uv[i] + v && uv[i] + v < 2 * gamma) ? 1 : 0;
        if (r != expect) {
          std::printf("    u=%llu v=%llu\n", (unsigned long long)uv[i], (unsigned long long)v);
          REQUIRE(false);
        }
      }
    }
  }
}
}  // namespace

TEST_CASE(shift_compare_lemma1) {
  for (auto L : {Level::ML_DSA_44, Level::ML_DSA_65, Level::ML_DSA_87}) {
    const auto& tp = tparams(L);
    check_shift_compare(tp, tp.a, uint64_t(tp.P->gamma1), uint64_t(2) * tp.P->gamma1 - 1);
    check_shift_compare(tp, tp.w0bits, uint64_t(tp.P->gamma2), uint64_t(2) * tp.P->gamma2);
  }
}

TEST_CASE(cpost_gate_counts_match_paper) {
  // Paper, Table 2 / Appendix 7: 18,431 / 28,159 / 34,559 AND gates.
  REQUIRE(build_cpost(tparams(Level::ML_DSA_44)).garbled_and_count() == 18431);
  REQUIRE(build_cpost(tparams(Level::ML_DSA_65)).garbled_and_count() == 28159);
  REQUIRE(build_cpost(tparams(Level::ML_DSA_87)).garbled_and_count() == 34559);
  const auto& tp = tparams(Level::ML_DSA_44);
  REQUIRE(tp.p == 157 && tp.b == 8 && tp.a == 18 && tp.aw == 6 && tp.w0bits == 18);
  REQUIRE(tparams(Level::ML_DSA_65).p == 397 && tparams(Level::ML_DSA_87).p == 241);
  std::printf("    C_pre ANDs per coefficient (w / z): ML-DSA-44 %zu / %zu, depth %zu / %zu\n",
              build_cpre_w(tp).and_count(), build_cpre_z(tp).and_count(), build_cpre_w(tp).and_depth(),
              build_cpre_z(tp).and_depth());
}

TEST_CASE(modsub_circuit) {
  Circuit c = build_modsub(3, 8, 157);
  std::vector<uint64_t> R(64), T(64);
  Prg prg;
  for (int i = 0; i < 64; ++i) {
    R[i] = prg.uniform(5);
    T[i] = prg.uniform(157);
  }
  auto in = planes(R, 3);
  append(in, planes(T, 8));
  auto out = eval_plain(c, in, {});
  for (int i = 0; i < 64; ++i) REQUIRE(get(out, 0, 8, i) == (R[i] + 157 - T[i]) % 157);
}
