// Triptych threshold ML-DSA: key generation, offline and online signing.
#include "pqc_mpc/tmldsa.h"

#include "pqc_mpc/keccak.h"

namespace pqc_mpc::tmldsa {

using mldsa::Challenge;
using mldsa::N;
using mldsa::Poly;
using mldsa::PolyVec;
using mldsa::Q;

namespace {

constexpr uint32_t kTypeKeyGen = 0x544b4731;   // "TKG1"
constexpr uint32_t kTypePresign = 0x54505231;  // "TPR1"
constexpr uint32_t kTypeOnline = 0x544f4e31;   // "TON1"
constexpr uint32_t kTypeSign = 0x54534731;     // "TSG1"
constexpr uint32_t kKeyMagic = 0x534b5150;     // "PQKS"
constexpr uint32_t kKeyVersion = 1;

std::vector<std::pair<int, int>> support(const Challenge& c) {
  std::vector<std::pair<int, int>> s;
  for (int j = 0; j < N; ++j)
    if (c[j]) s.emplace_back(j, c[j]);
  return s;
}

// out = c * in in Z_mod[X]/(X^N + 1), for `polys` consecutive polynomials.
void chal_mul(const Challenge& c, const uint32_t* in, uint32_t* out, size_t polys, uint32_t mod) {
  auto sup = support(c);
  for (size_t p = 0; p < polys; ++p) {
    const uint32_t* a = in + p * N;
    uint32_t* o = out + p * N;
    std::fill(o, o + N, 0u);
    for (auto [j, sgn] : sup)
      for (int i = 0; i < N; ++i) {
        int idx = i + j;
        bool neg = sgn < 0;
        if (idx >= N) {
          idx -= N;
          neg = !neg;
        }
        o[idx] = neg ? sub_mod(o[idx], a[i], mod) : add_mod(o[idx], a[i], mod);
      }
  }
}

Poly chal_mul_poly(const Challenge& c, const Poly& a) {
  uint32_t in[N], out[N];
  for (int i = 0; i < N; ++i) in[i] = uint32_t(a[i]);
  chal_mul(c, in, out, 1, Q);
  Poly r;
  for (int i = 0; i < N; ++i) r[i] = int32_t(out[i]);
  return r;
}

// Parity of c * x: cyclic convolution over F2 with the support of c.
BoolShares chal_mul_gf2(const Challenge& c, const BoolShares& in, size_t polys) {
  auto sup = support(c);
  BoolShares out(in.n, in.me, in.size);
  for (size_t p = 0; p < polys; ++p)
    for (auto [j, sgn] : sup)
      for (int i = 0; i < N; ++i) out.xor_elem(p * N + size_t((i + j) % N), in, p * N + i);
  return out;
}

PolyVec to_polyvec(const std::vector<uint32_t>& v, size_t polys) {
  PolyVec r(polys);
  for (size_t p = 0; p < polys; ++p)
    for (int i = 0; i < N; ++i) r[p][i] = int32_t(v[p * N + i]);
  return r;
}

auto matvec_fn(const KeyShare& ks) {
  return [&ks](const uint32_t* in, uint32_t* out) {
    const auto& P = mldsa::params(ks.level);
    PolyVec v(P.l);
    for (int p = 0; p < P.l; ++p)
      for (int i = 0; i < N; ++i) v[p][i] = int32_t(in[p * N + i]);
    PolyVec r = mldsa::matvec(ks.A_hat, v);
    for (int p = 0; p < P.k; ++p)
      for (int i = 0; i < N; ++i) out[p * N + i] = uint32_t(r[p][i]);
  };
}

// Equation (4): ||z|| < gamma1 - beta and ||Az - ct - 2 gamma2 w1|| < gamma2 - beta + eta.
bool response_ok(const KeyShare& ks, const Challenge& c, const PolyVec& z, const PolyVec& w1) {
  const auto& P = mldsa::params(ks.level);
  if (mldsa::inf_norm(z) >= P.gamma1 - P.beta) return false;
  PolyVec az = mldsa::matvec(ks.A_hat, z);
  for (int r = 0; r < P.k; ++r) {
    Poly ct = chal_mul_poly(c, ks.t[r]);
    for (int i = 0; i < N; ++i) {
      int32_t v = mldsa::freeze(int64_t(az[r][i]) - ct[i] - int64_t(2) * P.gamma2 * w1[r][i]);
      int32_t cv = mldsa::centered(v);
      if (cv < 0) cv = -cv;
      if (cv >= P.gamma2 - P.beta + P.eta) return false;
    }
  }
  return true;
}

// Local completion: hint, final checks and FIPS 204 verification.
Bytes finalize(const KeyShare& ks, const Bytes& ctilde, const Challenge& c, const PolyVec& z, const Bytes& mprime) {
  const auto& P = mldsa::params(ks.level);
  PolyVec az = mldsa::matvec(ks.A_hat, z);
  std::vector<std::vector<uint8_t>> h(P.k, std::vector<uint8_t>(N, 0));
  int weight = 0;
  int32_t d0norm = 0;
  for (int r = 0; r < P.k; ++r) {
    Poly ct = chal_mul_poly(c, ks.t[r]);
    Poly d0 = chal_mul_poly(c, ks.t0[r]);
    for (int i = 0; i < N; ++i) {
      int32_t x = mldsa::freeze(int64_t(az[r][i]) - ct[i] + d0[i]);
      bool hb = mldsa::make_hint(mldsa::freeze(-int64_t(d0[i])), x, P.gamma2);
      h[r][i] = hb;
      weight += hb;
      int32_t cv = mldsa::centered(d0[i]);
      d0norm = std::max(d0norm, cv < 0 ? -cv : cv);
    }
  }
  if (d0norm >= P.gamma2 || weight > P.omega) return {};
  Bytes sig = mldsa::sig_encode(P, ctilde, z, h);
  if (!mldsa::verify_internal(ks.level, ks.pk, mprime, sig)) return {};
  return sig;
}

void pay_pad(const Bytes& sid, uint32_t j, const Block& R, uint8_t* out, size_t len) {
  Shake256 h;
  h.absorb_str("pqc_mpc/tmldsa/pay");
  h.absorb(sid);
  h.absorb_u32(j);
  h.absorb(R.w, kBlockBytes);
  h.squeeze(out, len);
}

std::vector<std::vector<uint8_t>> to_bitplanes(const std::vector<uint32_t>& v, uint32_t bits) {
  std::vector<std::vector<uint8_t>> planes(bits, std::vector<uint8_t>(v.size()));
  for (uint32_t k = 0; k < bits; ++k)
    for (size_t i = 0; i < v.size(); ++i) planes[k][i] = (v[i] >> k) & 1;
  return planes;
}

}  // namespace

// --------------------------------------------------------------------- KeyShare

Bytes KeyShare::key_id() const { return sha3_256(pk); }

void KeyShare::derive() {
  const auto& P = mldsa::params(level);
  check(mldsa::pk_decode(P, pk, rho, t1), ErrorCode::Format, "key share: bad public key");
  check(t.size() == size_t(P.k), ErrorCode::Format, "key share: bad t");
  t0.assign(P.k, Poly{});
  for (int r = 0; r < P.k; ++r)
    for (int i = 0; i < N; ++i) {
      int32_t a1, a0;
      check(t[r][i] >= 0 && t[r][i] < Q, ErrorCode::Format, "key share: t out of range");
      mldsa::power2round(t[r][i], a1, a0);
      check(a1 == t1[r][i], ErrorCode::Format, "key share: t inconsistent with public key");
      t0[r][i] = mldsa::freeze(a0);
    }
  tr = shake256(pk, 64);
  A_hat = mldsa::expand_a(rho, P);
}

Bytes KeyShare::serialize() const {
  Writer w;
  w.u32(kKeyMagic);
  w.u32(kKeyVersion);
  w.u8(uint8_t(level));
  w.u32(n);
  w.u32(me);
  w.bytes(pk);
  for (auto& p : t) w.raw(p.data(), N * 4);
  gk.serialize(w);
  s_q.serialize(w);
  e_q.serialize(w);
  s_p.serialize(w);
  e_p.serialize(w);
  lsb_s.serialize(w);
  lsb_e.serialize(w);
  return w.take();
}

std::shared_ptr<KeyShare> KeyShare::deserialize(const Bytes& b) {
  Reader r(b);
  check(r.u32() == kKeyMagic, ErrorCode::Format, "key share: bad magic");
  check(r.u32() == kKeyVersion, ErrorCode::Format, "key share: unsupported version");
  auto ks = std::make_shared<KeyShare>();
  ks->level = mldsa::level_from_int(r.u8());
  const auto& P = mldsa::params(ks->level);
  const auto& tp = tparams(ks->level);
  ks->n = r.u32();
  ks->me = r.u32();
  check(ks->n >= 2 && ks->me < ks->n, ErrorCode::Format, "key share: bad party index");
  ks->pk = r.bytes();
  ks->t.assign(P.k, Poly{});
  for (auto& p : ks->t) r.raw(p.data(), N * 4);
  ks->gk = GlobalKeys::deserialize(r);
  ks->s_q = ArithShares::deserialize(r);
  ks->e_q = ArithShares::deserialize(r);
  ks->s_p = ArithShares::deserialize(r);
  ks->e_p = ArithShares::deserialize(r);
  ks->lsb_s = BoolShares::deserialize(r);
  ks->lsb_e = BoolShares::deserialize(r);
  r.expect_done();
  auto ok = [&](const ArithShares& a, uint32_t mod, size_t size) {
    return a.n == ks->n && a.me == ks->me && a.mod == mod && a.size == size;
  };
  check(ok(ks->s_q, Q, tp.nz()) && ok(ks->e_q, Q, tp.nw()) && ok(ks->s_p, tp.p, tp.nz()) && ok(ks->e_p, tp.p, tp.nw()),
        ErrorCode::Format, "key share: inconsistent shares");
  check(ks->lsb_s.size == tp.nz() && ks->lsb_e.size == tp.nw() && ks->lsb_s.me == ks->me && ks->lsb_e.me == ks->me,
        ErrorCode::Format, "key share: inconsistent parity shares");
  ks->derive();
  return ks;
}

// ------------------------------------------------------------- key generation

Task<std::shared_ptr<KeyShare>> run_keygen(Protocol& P, Level level, CorrelatedRandomness& cr) {
  const TParams& tp = tparams(level);
  const auto& MP = *tp.P;
  const uint32_t n = P.parties(), me = P.party();
  check(cr.parties() == n && cr.party() == me, ErrorCode::BadArg, "keygen: randomness for another party");
  const GlobalKeys& gk = cr.global_keys();
  const size_t nz = tp.nz(), nw = tp.nw(), total = nz + nw;

  Bytes sid = co_await agree_session_id(P, std::string("keygen/") + MP.name);
  const std::string lbl = "keygen/" + to_hex(sid);

  // 1. Bounded edaBits R_s, R_e in [0, 2 eta] and fresh edaBits T_s, T_e mod p.
  ArithShares rs_q, re_q, ts_p, te_p;
  std::vector<BoolShares> rs_b, re_b, ts_b, te_b;
  co_await bounded_edabits(P, cr, lbl + "/Rs", Q, tp.ae, uint32_t(2 * MP.eta), nz, rs_q, rs_b);
  co_await bounded_edabits(P, cr, lbl + "/Re", Q, tp.ae, uint32_t(2 * MP.eta), nw, re_q, re_b);
  cr.edabits(lbl + "/Ts", tp.p, tp.b, nz, ts_p, ts_b);
  cr.edabits(lbl + "/Te", tp.p, tp.b, nw, te_p, te_b);

  // 2. V = (R - T) mod p in GMW, then open V.
  std::vector<BoolShares> in;
  for (uint32_t k = 0; k < tp.ae; ++k) in.push_back(BoolShares::concat({&rs_b[k], &re_b[k]}));
  for (uint32_t k = 0; k < tp.b; ++k) in.push_back(BoolShares::concat({&ts_b[k], &te_b[k]}));
  const Circuit modsub = build_modsub(tp.ae, tp.b, tp.p);
  auto vb = co_await gmw_eval(P, cr, lbl + "/modsub", modsub, std::move(in), {}, total);
  std::vector<const BoolShares*> vparts;
  for (auto& x : vb) vparts.push_back(&x);
  auto vbits = co_await open_to_all(P, gk, BoolShares::concat(vparts));
  std::vector<uint32_t> pubv(total);
  for (size_t i = 0; i < total; ++i) {
    uint32_t v = 0;
    for (uint32_t k = 0; k < tp.b; ++k) v |= uint32_t(vbits[k * total + i]) << k;
    check(v < tp.p, ErrorCode::Abort, "keygen: opened residue out of range");
    pubv[i] = sub_mod(uint32_t(MP.eta) % tp.p, v, tp.p);  // eta - V
  }

  // 3. [s]_p = eta - V - [T]_p.
  ArithShares sp_all = ArithShares::concat({&ts_p, &te_p});
  sp_all.negate();
  sp_all.add_public(pubv, gk.alpha(tp.p));

  // 4. Public seed rho, [s]_q = eta - [R_s]_q, open t = A s + e.
  BoolShares rho_bits = cr.random_bits(lbl + "/rho", 256);
  auto rho_v = co_await open_to_all(P, gk, rho_bits);
  auto ks = std::make_shared<KeyShare>();
  ks->level = level;
  ks->n = n;
  ks->me = me;
  ks->gk = gk;
  for (int i = 0; i < 32; ++i) {
    uint8_t byte = 0;
    for (int k = 0; k < 8; ++k) byte |= uint8_t(rho_v[8 * i + k] << k);
    ks->rho[i] = byte;
  }
  ks->A_hat = mldsa::expand_a(ks->rho, MP);
  ks->s_q = rs_q;
  ks->s_q.negate();
  ks->s_q.add_public_scalar(uint32_t(MP.eta), gk.alpha(Q));
  ks->e_q = re_q;
  ks->e_q.negate();
  ks->e_q.add_public_scalar(uint32_t(MP.eta), gk.alpha(Q));
  ArithShares t_q = ks->s_q.map_linear(nw, matvec_fn(*ks));
  t_q += ks->e_q;
  auto tv = co_await open_to_all(P, gk, t_q);

  // 5. Public key and stored shares.
  ks->t = to_polyvec(tv, MP.k);
  PolyVec t1(MP.k);
  for (int r = 0; r < MP.k; ++r)
    for (int i = 0; i < N; ++i) {
      int32_t a1, a0;
      mldsa::power2round(ks->t[r][i], a1, a0);
      t1[r][i] = a1;
    }
  ks->pk = mldsa::pk_encode(ks->rho, t1);
  ks->s_p = sp_all.slice(0, nz);
  ks->e_p = sp_all.slice(nz, nw);
  ks->lsb_s = rs_b[0];
  ks->lsb_e = re_b[0];
  ks->derive();
  co_return ks;
}

// ---------------------------------------------------------------- offline phase

Task<std::unique_ptr<Presignature>> run_presign(Protocol& P, const KeyShare& ks, CorrelatedRandomness& cr) {
  const TParams& tp = tparams(ks.level);
  const auto& MP = *tp.P;
  const uint32_t n = P.parties(), me = P.party();
  check(cr.parties() == n && cr.party() == me && ks.n == n && ks.me == me, ErrorCode::BadArg,
        "presign: inconsistent party setup");
  const GlobalKeys& gk = ks.gk;
  check(gk.delta == cr.global_keys().delta, ErrorCode::BadArg, "presign: key share and randomness use different keys");
  const size_t nz = tp.nz(), nw = tp.nw(), total = nz + nw;

  auto ps = std::make_unique<Presignature>();
  ps->key_id = ks.key_id();
  ps->sid = co_await agree_session_id(P, "presign/" + to_hex(ps->key_id));
  const std::string lbl = "presign/" + to_hex(ps->sid);

  // Step 1: correlated randomness.
  ArithShares ry_q, rew_q, rw_q;
  std::vector<BoolShares> ry_b, rew_b, rw_b, rs_b;
  cr.edabits(lbl + "/Ry", Q, tp.a, nz, ry_q, ry_b);
  co_await bounded_edabits(P, cr, lbl + "/Rew", Q, tp.ae, uint32_t(2 * MP.eta), nw, rew_q, rew_b);
  cr.edabits(lbl + "/Rw", Q, tp.aq, nw, rw_q, rw_b);
  cr.edabits(lbl + "/RS", tp.p, tp.b, total, ps->rs_p, rs_b);
  ps->b = cr.random_bits(lbl + "/B", total);

  // Step 2: y = gamma1 - R_y, e_w = eta - R_ew, w = A y + e_w; open delta_w = w - R_w.
  ps->y_q = ry_q;
  ps->y_q.negate();
  ps->y_q.add_public_scalar(uint32_t(MP.gamma1), gk.alpha(Q));
  ArithShares ew_q = rew_q;
  ew_q.negate();
  ew_q.add_public_scalar(uint32_t(MP.eta), gk.alpha(Q));
  ArithShares dw_q = ps->y_q.map_linear(nw, matvec_fn(ks));
  dw_q += ew_q;
  dw_q -= rw_q;
  auto dw = co_await open_to_all(P, gk, dw_q);

  // Step 3: C_pre in GMW on the low-bit and response coefficients.
  std::vector<BoolShares> win;
  for (auto& x : rw_b) win.push_back(std::move(x));
  for (auto& x : rs_b) win.push_back(x.slice(nz, nw));
  win.push_back(ps->b.slice(nz, nw));
  auto wout = co_await gmw_eval(P, cr, lbl + "/cprew", cpre_w_circuit(ks.level), std::move(win),
                                to_bitplanes(dw, tp.aq), nw);
  std::vector<BoolShares> zin;
  for (auto& x : ry_b) zin.push_back(std::move(x));
  for (auto& x : rs_b) zin.push_back(x.slice(0, nz));
  zin.push_back(ps->b.slice(0, nz));
  auto zout = co_await gmw_eval(P, cr, lbl + "/cprez", cpre_z_circuit(ks.level), std::move(zin), {}, nz);

  ps->w1.assign(wout.begin(), wout.begin() + tp.aw);

  // Step 4: garble C_post with (M, K) as offline shared inputs.
  const uint32_t per = tp.b + 1;
  BoolShares shared(n, me, total * per);
  for (size_t i = 0; i < total; ++i) {
    const bool z = i < nz;
    const size_t ci = z ? i : i - nz;
    for (uint32_t k = 0; k <= tp.b; ++k) {
      const BoolShares& src = z ? zout[k] : wout[tp.aw + k];
      shared.set(i * per + k, src, ci);
    }
  }
  co_await garble_offline(P, cr, lbl + "/cpost", cpost_circuit(ks.level), shared, ps->gc);
  co_return ps;
}

// ----------------------------------------------------------------- online phase

Task<Bytes> run_sign_online(Protocol& P, const KeyShare& ks, Presignature& ps, const Bytes& mprime) {
  check(!ps.used, ErrorCode::State, "presignature already used");
  ps.used = true;
  check(ps.key_id == ks.key_id(), ErrorCode::BadArg, "presignature belongs to another key");
  const TParams& tp = tparams(ks.level);
  const auto& MP = *tp.P;
  const uint32_t n = P.parties(), me = P.party();
  const GlobalKeys& gk = ks.gk;
  const size_t nz = tp.nz(), nw = tp.nw(), total = nz + nw;
  const auto others = P.everyone_else();

  const Bytes mu = mldsa::compute_mu(ks.tr, mprime);
  Bytes mu_digest;
  {
    Sha3_256 h;
    h.absorb_str("pqc_mpc/tmldsa/mu");
    h.absorb(ps.sid).absorb(mu);
    mu_digest = h.digest();
  }

  // Round 1: open w1; compute the challenge.
  std::vector<const BoolShares*> w1p;
  for (auto& x : ps.w1) w1p.push_back(&x);
  const BoolShares w1all = BoolShares::concat(w1p);
  std::vector<uint8_t> w1v;
  {
    std::vector<Writer> w(n);
    for (uint32_t j = 0; j < n; ++j)
      if (others[j]) {
        w[j].raw(mu_digest.data(), 32);
        put_open(w1all, j, w[j]);
      }
    auto in = co_await P.exchange(make_outbox(w, others), others);
    auto rd = make_readers(in);
    for (uint32_t j = 0; j < n; ++j)
      if (others[j])
        check(ct_equal(rd[j].ptr(32), mu_digest.data(), 32), ErrorCode::Abort,
              "parties are not signing the same message");
    w1v = take_open(w1all, gk, rd, others);
    for (uint32_t j = 0; j < n; ++j)
      if (others[j]) rd[j].expect_done();
  }
  PolyVec w1(MP.k);
  for (int r = 0; r < MP.k; ++r)
    for (int i = 0; i < N; ++i) {
      uint32_t v = 0;
      for (uint32_t k = 0; k < tp.aw; ++k) v |= uint32_t(w1v[k * nw + size_t(r) * N + i]) << k;
      check(v < tp.m, ErrorCode::Abort, "opened w1 out of range");
      w1[r][i] = int32_t(v);
    }
  Bytes ctilde;
  {
    Shake256 h;
    h.absorb(mu).absorb(mldsa::w1_encode(w1, MP));
    ctilde = h.squeeze(MP.ctilde_bytes());
  }
  const Challenge c = mldsa::sample_in_ball(ctilde.data(), ctilde.size(), MP.tau);

  // Round 2: open delta_H = R_S - (beta - cs, beta + ce) mod p and epsilon = LSB(H) ^ B.
  const auto& alpha_p = gk.alpha(tp.p);
  ArithShares hz = ks.s_p.map_linear(nz, [&](const uint32_t* a, uint32_t* o) { chal_mul(c, a, o, MP.l, tp.p); });
  ArithShares hw = ks.e_p.map_linear(nw, [&](const uint32_t* a, uint32_t* o) { chal_mul(c, a, o, MP.k, tp.p); });
  hz.negate();
  hz.add_public_scalar(uint32_t(MP.beta), alpha_p);
  hw.add_public_scalar(uint32_t(MP.beta), alpha_p);
  ArithShares dH = ps.rs_p;
  dH -= ArithShares::concat({&hz, &hw});
  BoolShares ez = chal_mul_gf2(c, ks.lsb_s, MP.l);
  BoolShares ew = chal_mul_gf2(c, ks.lsb_e, MP.k);
  BoolShares eps = BoolShares::concat({&ez, &ew});
  eps ^= ps.b;
  if (MP.beta & 1) eps.xor_public(std::vector<uint8_t>(total, 1), gk.delta);
  std::vector<uint32_t> dHv;
  std::vector<uint8_t> epsv;
  {
    std::vector<Writer> w(n);
    for (uint32_t j = 0; j < n; ++j)
      if (others[j]) {
        put_open(dH, j, w[j]);
        put_open(eps, j, w[j]);
      }
    auto in = co_await P.exchange(make_outbox(w, others), others);
    auto rd = make_readers(in);
    dHv = take_open(dH, gk, rd, others);
    epsv = take_open(eps, gk, rd, others);
    for (uint32_t j = 0; j < n; ++j)
      if (others[j]) rd[j].expect_done();
  }
  const uint32_t per = tp.b + 1;
  std::vector<uint8_t> pubv(total * per);
  for (size_t i = 0; i < total; ++i) {
    for (uint32_t k = 0; k < tp.b; ++k) pubv[i * per + k] = (dHv[i] >> k) & 1;
    pubv[i * per + tp.b] = epsv[i];
  }

  // Round 3: garblers send C_post input labels and their encrypted share of z.
  ArithShares zq = ks.s_q.map_linear(nz, [&](const uint32_t* a, uint32_t* o) { chal_mul(c, a, o, MP.l, Q); });
  zq += ps.y_q;
  const size_t zbytes = nz * 4, payload_len = zbytes + 32;
  uint8_t r = 0;
  PolyVec z;
  std::vector<Block> rstr(n);
  if (me != 0) {
    std::vector<Writer> w(n);
    w[0].bytes(garbler_public_labels(ps.gc, gk, pubv));
    Bytes payload(payload_len);
    std::memcpy(payload.data(), zq.val.data(), zbytes);
    Bytes dig = sha3_256(zq.mac_row(0, 0), size_t(zq.theta) * nz * 4);
    std::memcpy(payload.data() + zbytes, dig.data(), 32);
    // Encrypted under the output string for r = 1, i.e. masked value 1 ^ pi_o.
    const Block& accept = ps.gc.out_mask ? ps.gc.out_R0 : ps.gc.out_R1;
    Bytes pad(payload_len);
    pay_pad(ps.sid, me, accept, pad.data(), payload_len);
    for (size_t t = 0; t < payload_len; ++t) payload[t] ^= pad[t];
    w[0].bytes(payload);
    co_await P.exchange(make_outbox(w, P.only(0)), P.nobody());
  } else {
    auto in = co_await P.exchange(Outbox(n), others);
    std::vector<Bytes> labels(n), cts(n);
    for (uint32_t j = 1; j < n; ++j) {
      Reader rd(in[j]);
      labels[j] = rd.bytes();
      cts[j] = rd.bytes();
      rd.expect_done();
      check(cts[j].size() == payload_len, ErrorCode::Abort, "bad payload size");
    }
    GarbledOutput go = garbled_evaluate(ps.gc, gk, pubv, labels);
    r = go.value;
    rstr = go.out_strings;
    if (r) {
      const auto& alpha_q = gk.alpha(Q);
      std::vector<uint32_t> zsum = zq.val, zj(nz), expect(size_t(zq.theta) * nz);
      Bytes pad(payload_len);
      for (uint32_t j = 1; j < n; ++j) {
        pay_pad(ps.sid, j, go.out_strings[j], pad.data(), payload_len);
        for (size_t t = 0; t < payload_len; ++t) cts[j][t] ^= pad[t];
        std::memcpy(zj.data(), cts[j].data(), zbytes);
        for (size_t i = 0; i < nz; ++i) check(zj[i] < uint32_t(Q), ErrorCode::Abort, "share of z out of range");
        for (uint32_t t = 0; t < zq.theta; ++t) {
          const uint32_t* k = zq.key_row(j, t);
          for (size_t i = 0; i < nz; ++i) expect[t * nz + i] = add_mod(k[i], mul_mod(alpha_q[t], zj[i], Q), Q);
        }
        Bytes d = sha3_256(expect.data(), expect.size() * 4);
        check(ct_equal(d.data(), cts[j].data() + zbytes, 32), ErrorCode::Abort,
              "MAC check of z share failed for party " + std::to_string(j));
        for (size_t i = 0; i < nz; ++i) zsum[i] = add_mod(zsum[i], zj[i], Q);
      }
      z = to_polyvec(zsum, MP.l);
    }
  }

  // Round 4: party 0 delivers r (authenticated by the output string) and z.
  if (me == 0) {
    check(!r || response_ok(ks, c, z, w1), ErrorCode::Abort, "response failed the norm checks");
    std::vector<Writer> w(n);
    for (uint32_t j = 1; j < n; ++j) {
      w[j].u8(r);
      w[j].raw(rstr[j].w, kBlockBytes);
      if (r)
        for (auto& p : z) w[j].raw(p.data(), N * 4);
    }
    co_await P.exchange(make_outbox(w, others), P.nobody());
  } else {
    auto in = co_await P.exchange(Outbox(n), P.only(0));
    Reader rd(in[0]);
    const uint8_t st = rd.u8();
    Block R;
    rd.raw(R.w, kBlockBytes);
    uint8_t masked_out;
    if (R == ps.gc.out_R0)
      masked_out = 0;
    else if (R == ps.gc.out_R1)
      masked_out = 1;
    else
      fail(ErrorCode::Abort, "invalid output string from party 0");
    r = masked_out ^ ps.gc.out_mask;
    check(st == r, ErrorCode::Abort, "inconsistent result from party 0");
    if (r) {
      z.assign(MP.l, Poly{});
      for (auto& p : z) {
        rd.raw(p.data(), N * 4);
        for (int32_t v : p) check(v >= 0 && v < Q, ErrorCode::Abort, "z out of range");
      }
      check(response_ok(ks, c, z, w1), ErrorCode::Abort, "response failed the norm checks");
    }
    rd.expect_done();
  }
  if (!r) co_return Bytes{};
  co_return finalize(ks, ctilde, c, z, mprime);
}

// -------------------------------------------------------------------- protocols

KeyGenProtocol::KeyGenProtocol(Level level, std::shared_ptr<CorrelatedRandomness> cr)
    : Protocol(cr->parties(), cr->party(), kTypeKeyGen), level_(level), cr_(std::move(cr)) {}

Task<void> KeyGenProtocol::body() { result_ = co_await run_keygen(*this, level_, *cr_); }

std::shared_ptr<KeyShare> KeyGenProtocol::key_share() const {
  check(result_ != nullptr, ErrorCode::State, "key generation not finished");
  return result_;
}

PresignProtocol::PresignProtocol(std::shared_ptr<const KeyShare> key, std::shared_ptr<CorrelatedRandomness> cr)
    : Protocol(key->n, key->me, kTypePresign), key_(std::move(key)), cr_(std::move(cr)) {}

Task<void> PresignProtocol::body() { result_ = co_await run_presign(*this, *key_, *cr_); }

std::unique_ptr<Presignature> PresignProtocol::take_presignature() {
  check(result_ != nullptr, ErrorCode::State, "presignature not available");
  return std::move(result_);
}

SignOnlineProtocol::SignOnlineProtocol(std::shared_ptr<const KeyShare> key, std::unique_ptr<Presignature> pre,
                                       Bytes message, Bytes context)
    : Protocol(key->n, key->me, kTypeOnline), key_(std::move(key)), pre_(std::move(pre)) {
  check(pre_ != nullptr, ErrorCode::BadArg, "missing presignature");
  mprime_ = mldsa::format_message(message.data(), message.size(), context);
}

Task<void> SignOnlineProtocol::body() {
  sig_ = co_await run_sign_online(*this, *key_, *pre_, mprime_);
  outcome_ = sig_.empty() ? AttemptOutcome::Rejected : AttemptOutcome::Signed;
  pre_.reset();
}

const Bytes& SignOnlineProtocol::signature() const {
  check(outcome_ == AttemptOutcome::Signed, ErrorCode::State, "no signature");
  return sig_;
}

SignProtocol::SignProtocol(std::shared_ptr<const KeyShare> key, std::shared_ptr<CorrelatedRandomness> cr,
                           Bytes message, Bytes context, uint32_t max_attempts)
    : Protocol(key->n, key->me, kTypeSign), key_(std::move(key)), cr_(std::move(cr)), max_attempts_(max_attempts) {
  mprime_ = mldsa::format_message(message.data(), message.size(), context);
}

Task<void> SignProtocol::body() {
  for (attempts_ = 1; attempts_ <= max_attempts_; ++attempts_) {
    auto ps = co_await run_presign(*this, *key_, *cr_);
    Bytes s = co_await run_sign_online(*this, *key_, *ps, mprime_);
    if (!s.empty()) {
      sig_ = std::move(s);
      co_return;
    }
  }
  fail(ErrorCode::Crypto, "threshold signing: too many rejected attempts");
}

const Bytes& SignProtocol::signature() const {
  check(!sig_.empty(), ErrorCode::State, "no signature");
  return sig_;
}

}  // namespace pqc_mpc::tmldsa
