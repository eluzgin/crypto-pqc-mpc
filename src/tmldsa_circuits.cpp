// Circuits of the Triptych protocol (Figure 9, Appendix 7) and parameters.
#include <map>
#include <mutex>

#include "pqc_mpc/tmldsa.h"

namespace pqc_mpc::tmldsa {

using mldsa::Q;
using Bits = Builder::Bits;
using W = Builder::W;

namespace {

uint32_t bitlen(uint64_t v) {
  uint32_t b = 0;
  while (v) {
    ++b;
    v >>= 1;
  }
  return b;
}

bool is_prime(uint32_t x) {
  if (x < 2) return false;
  for (uint32_t d = 2; d * d <= x; ++d)
    if (x % d == 0) return false;
  return true;
}

TParams make_tparams(Level level) {
  TParams t{};
  t.level = level;
  t.P = &mldsa::params(level);
  const auto& P = *t.P;
  t.p = uint32_t(2 * P.beta + 1);
  while (!is_prime(t.p)) ++t.p;
  t.b = bitlen(t.p - 1);  // ceil(log2 p) for non-powers of two
  t.a = bitlen(uint64_t(2) * P.gamma1 - 1);
  t.aq = bitlen(Q - 1);
  t.m = uint32_t((Q - 1) / (2 * P.gamma2));
  t.aw = bitlen(t.m - 1);
  t.qbits = bitlen(t.m);
  t.ae = bitlen(uint64_t(2) * P.eta);
  t.w0bits = bitlen(uint64_t(2) * P.gamma2);
  t.theta_q = theta_for_modulus(Q);
  t.theta_p = theta_for_modulus(t.p);
  // The masked comparison needs 2*gamma = 0 mod 2^b (Appendix 7, Step 4).
  check((uint64_t(2) * P.gamma1) % (uint64_t(1) << t.b) == 0 && (uint64_t(2) * P.gamma2) % (uint64_t(1) << t.b) == 0,
        ErrorCode::State, "tparams: 2*gamma not divisible by 2^b");
  check(P.eta % 2 == 0, ErrorCode::State, "tparams: eta must be even");
  return t;
}

struct CpreWCore {
  Bits w1, u;
};

// w = (R_w + delta_w) mod q; (w1, w0) = Decompose(w); u = gamma2 - w0 (Figure 14).
CpreWCore cpre_w_core(Builder& B, const TParams& tp, const Bits& Rw, const Bits& dw) {
  const auto& P = *tp.P;
  const uint64_t alpha = uint64_t(2) * P.gamma2;
  W carry;
  Bits s = B.add(Rw, dw, tp.aq, Builder::ZERO, &carry);
  s.push_back(carry);  // aq+1 bits, s < 2q
  W lt;
  Bits d = B.sub(s, Builder::constant(Q, tp.aq + 1), tp.aq + 1, &lt);
  Bits w = B.mux(lt, Builder::resize(s, tp.aq), Builder::resize(d, tp.aq));
  // X = w + gamma2 - 1 < q + gamma2 < 2^(aq+1).
  Bits rem = B.add(w, Builder::constant(P.gamma2 - 1, tp.aq + 1), tp.aq + 1);
  // Restoring division by alpha: Q = floor(X / alpha), rem = X mod alpha.
  Bits quo(tp.qbits);
  for (int k = int(tp.qbits) - 1; k >= 0; --k) {
    const uint64_t Dk = alpha << k;
    const size_t width = std::max<size_t>(rem.size(), bitlen(Dk));
    W br;
    Bits diff = B.sub(rem, Builder::constant(Dk, width), width, &br);
    W qk = B.NOT(br);
    quo[k] = qk;
    rem = B.mux(qk, diff, Builder::resize(rem, width));
    rem = Builder::resize(rem, bitlen((alpha << k) - 1));  // invariant: rem < alpha * 2^k
  }
  // f = [Q == m] (Q <= m always), w1 = (1 - f) Q.
  W f = Builder::ONE;
  for (uint32_t i = 0; i < tp.qbits; ++i)
    if ((tp.m >> i) & 1) f = B.AND(f, quo[i]);
  W nf = B.NOT(f);
  Bits w1(tp.aw);
  for (uint32_t i = 0; i < tp.aw; ++i) w1[i] = ((tp.m >> i) & 1) ? B.AND(quo[i], nf) : quo[i];
  // u = gamma2 - w0 = (alpha - 1 - rem) + f, in [0, alpha].
  Bits t = B.sub(Builder::constant(alpha - 1, tp.w0bits), rem, tp.w0bits);
  Bits u = B.add(t, Bits{f}, tp.w0bits);
  return {w1, u};
}

// M = (R_S - thr(u, gamma)) mod p, K = B ^ LSB(thr) ^ dir ^ LSB(M) (Equation 3, Lemma 1).
std::pair<Bits, W> mk_from_u(Builder& B, const TParams& tp, const Bits& u, uint64_t gamma, const Bits& RS, W Bb) {
  const uint64_t beta = uint64_t(tp.P->beta);
  W f1 = B.geq_const(u, 2 * gamma - 2 * beta);  // case 1
  W f3 = B.NOT(B.geq_const(u, 2 * beta + 1));   // case 3
  W f13 = B.XOR(f1, f3);
  // thr = (f1 ^ f3) * (-u + f3 * (2 beta + 1)) mod 2^b   (2 gamma = 0 mod 2^b)
  Bits negu = B.add(B.bnot(Builder::resize(u, tp.b)), Builder::constant(0, tp.b), tp.b, Builder::ONE);
  Bits k3 = B.and_bit(Builder::constant(2 * beta + 1, tp.b), f3);
  Bits thr = B.and_bit(B.add(negu, k3, tp.b), f13);
  W br;
  Bits D = B.sub(RS, thr, tp.b, &br);
  Bits M = B.add(D, B.and_bit(Builder::constant(tp.p, tp.b), br), tp.b);
  W dir = B.NOT(f1);
  W K = B.XOR(B.XOR(B.XOR(Bb, thr[0]), dir), M[0]);
  return {M, K};
}

}  // namespace

const TParams& tparams(Level level) {
  static const TParams t44 = make_tparams(Level::ML_DSA_44);
  static const TParams t65 = make_tparams(Level::ML_DSA_65);
  static const TParams t87 = make_tparams(Level::ML_DSA_87);
  switch (level) {
    case Level::ML_DSA_44:
      return t44;
    case Level::ML_DSA_65:
      return t65;
    case Level::ML_DSA_87:
      return t87;
  }
  fail(ErrorCode::BadArg, "unknown level");
}

Circuit build_cpre_w(const TParams& tp) {
  Builder B;
  Bits Rw = B.secrets(tp.aq);
  Bits RS = B.secrets(tp.b);
  W Bb = B.secret();
  Bits dw = B.pubs(tp.aq);
  auto core = cpre_w_core(B, tp, Rw, dw);
  auto [M, K] = mk_from_u(B, tp, core.u, uint64_t(tp.P->gamma2), RS, Bb);
  B.output(core.w1);
  B.output(M);
  B.output(K);
  return B.finish();
}

Circuit build_cpre_z(const TParams& tp) {
  Builder B;
  Bits Ry = B.secrets(tp.a);
  Bits RS = B.secrets(tp.b);
  W Bb = B.secret();
  auto [M, K] = mk_from_u(B, tp, Ry, uint64_t(tp.P->gamma1), RS, Bb);
  B.output(M);
  B.output(K);
  return B.finish();
}

Circuit build_cpost(const TParams& tp) {
  const size_t total = tp.nz() + tp.nw();
  Builder B;
  std::vector<Bits> M(total);
  std::vector<W> K(total);
  for (size_t i = 0; i < total; ++i) {
    M[i] = B.secrets(tp.b);
    K[i] = B.secret();
  }
  std::vector<Bits> dl(total);
  std::vector<W> eps(total);
  for (size_t i = 0; i < total; ++i) {
    dl[i] = B.pubs(tp.b);
    eps[i] = B.pub();
  }
  std::vector<W> r(total);
  for (size_t i = 0; i < total; ++i)
    r[i] = B.XOR(B.XOR(B.XOR(eps[i], K[i]), dl[i][0]), B.less_than(M[i], dl[i]));
  while (r.size() > 1) {
    std::vector<W> nr;
    for (size_t i = 0; i + 1 < r.size(); i += 2) nr.push_back(B.AND(r[i], r[i + 1]));
    if (r.size() % 2) nr.push_back(r.back());
    r.swap(nr);
  }
  B.output(r[0]);
  return B.finish();
}

Circuit build_modsub(uint32_t abits, uint32_t b, uint32_t p) {
  Builder B;
  Bits R = B.secrets(abits);
  Bits T = B.secrets(b);
  W br;
  Bits D = B.sub(R, T, b, &br);
  B.output(B.add(D, B.and_bit(Builder::constant(p, b), br), b));
  return B.finish();
}

Circuit build_cpre_w_debug(const TParams& tp) {
  Builder B;
  Bits Rw = B.secrets(tp.aq);
  Bits dw = B.pubs(tp.aq);
  auto core = cpre_w_core(B, tp, Rw, dw);
  B.output(core.w1);
  B.output(core.u);
  return B.finish();
}

Circuit build_mk_debug(const TParams& tp, uint32_t ubits, uint64_t gamma) {
  Builder B;
  Bits u = B.secrets(ubits);
  Bits RS = B.secrets(tp.b);
  W Bb = B.secret();
  auto [M, K] = mk_from_u(B, tp, u, gamma, RS, Bb);
  B.output(M);
  B.output(K);
  return B.finish();
}

namespace {
std::mutex g_circ_mu;
template <class F>
const Circuit& cached(std::map<int, std::unique_ptr<Circuit>>& m, Level level, F build) {
  std::lock_guard<std::mutex> g(g_circ_mu);
  auto& slot = m[int(level)];
  if (!slot) slot = std::make_unique<Circuit>(build(tparams(level)));
  return *slot;
}
}  // namespace

std::shared_ptr<const Circuit> cpost_circuit(Level level) {
  static std::map<int, std::shared_ptr<const Circuit>> m;
  std::lock_guard<std::mutex> g(g_circ_mu);
  auto& slot = m[int(level)];
  if (!slot) slot = std::make_shared<const Circuit>(build_cpost(tparams(level)));
  return slot;
}

const Circuit& cpre_w_circuit(Level level) {
  static std::map<int, std::unique_ptr<Circuit>> m;
  return cached(m, level, build_cpre_w);
}

const Circuit& cpre_z_circuit(Level level) {
  static std::map<int, std::unique_ptr<Circuit>> m;
  return cached(m, level, build_cpre_z);
}

std::shared_ptr<TrustedDealer> make_dealer(Level level, uint32_t n) {
  return TrustedDealer::create(n, {uint32_t(Q), tparams(level).p});
}

}  // namespace pqc_mpc::tmldsa
