#include "pqc_mpc/mpc.h"

#include <algorithm>
#include <memory>

#include "pqc_mpc/keccak.h"

namespace pqc_mpc {

// ------------------------------------------------------------------ opening

void put_open(const BoolShares& x, uint32_t to, Writer& w) {
  w.u64(x.size);
  w.bits_raw(x.bit.data(), x.size);
  w.raw(sha3_256(x.mac_row(to), x.size * kBlockBytes).data(), 32);
}

std::vector<uint8_t> take_open(const BoolShares& x, const GlobalKeys& gk, std::vector<Reader>& rd,
                               const std::vector<bool>& from) {
  std::vector<uint8_t> v = x.bit;
  std::vector<Block> expect(x.size);
  for (uint32_t j = 0; j < x.n; ++j) {
    if (!from[j]) continue;
    check(rd[j].u64() == x.size, ErrorCode::Format, "open: size mismatch");
    std::vector<uint8_t> sj = rd[j].bits_raw(x.size);
    const uint8_t* dig = rd[j].ptr(32);
    for (size_t i = 0; i < x.size; ++i) {
      expect[i] = x.K(j, i) ^ masked(sj[i], gk.delta);
      v[i] ^= sj[i];
    }
    Bytes d = sha3_256(expect.data(), x.size * kBlockBytes);
    if (!ct_equal(d.data(), dig, 32)) fail(ErrorCode::Abort, "open: MAC check failed for party " + std::to_string(j));
  }
  return v;
}

void put_open(const ArithShares& x, uint32_t to, Writer& w) {
  w.u64(x.size);
  w.raw(x.val.data(), x.size * 4);
  w.raw(sha3_256(x.mac_row(to, 0), size_t(x.theta) * x.size * 4).data(), 32);
}

std::vector<uint32_t> take_open(const ArithShares& x, const GlobalKeys& gk, std::vector<Reader>& rd,
                                const std::vector<bool>& from) {
  const auto& alpha = gk.alpha(x.mod);
  std::vector<uint32_t> v = x.val;
  std::vector<uint32_t> sj(x.size), expect(size_t(x.theta) * x.size);
  for (uint32_t j = 0; j < x.n; ++j) {
    if (!from[j]) continue;
    check(rd[j].u64() == x.size, ErrorCode::Format, "open: size mismatch");
    rd[j].raw(sj.data(), x.size * 4);
    const uint8_t* dig = rd[j].ptr(32);
    for (size_t i = 0; i < x.size; ++i) {
      check(sj[i] < x.mod, ErrorCode::Abort, "open: share out of range");
      v[i] = add_mod(v[i], sj[i], x.mod);
    }
    for (uint32_t t = 0; t < x.theta; ++t) {
      const uint32_t* k = x.key_row(j, t);
      for (size_t i = 0; i < x.size; ++i) expect[t * x.size + i] = add_mod(k[i], mul_mod(alpha[t], sj[i], x.mod), x.mod);
    }
    Bytes d = sha3_256(expect.data(), expect.size() * 4);
    if (!ct_equal(d.data(), dig, 32)) fail(ErrorCode::Abort, "open: MAC check failed for party " + std::to_string(j));
  }
  return v;
}

std::vector<Reader> make_readers(const std::vector<Bytes>& in) {
  std::vector<Reader> r;
  r.reserve(in.size());
  for (auto& b : in) r.emplace_back(b);
  return r;
}

Task<std::vector<uint8_t>> open_to_all(Protocol& P, const GlobalKeys& gk, const BoolShares& x) {
  std::vector<Writer> w(P.parties());
  auto others = P.everyone_else();
  for (uint32_t j = 0; j < P.parties(); ++j)
    if (others[j]) put_open(x, j, w[j]);
  auto in = co_await P.exchange(make_outbox(w, others), others);
  auto rd = make_readers(in);
  co_return take_open(x, gk, rd, others);
}

Task<std::vector<uint32_t>> open_to_all(Protocol& P, const GlobalKeys& gk, const ArithShares& x) {
  std::vector<Writer> w(P.parties());
  auto others = P.everyone_else();
  for (uint32_t j = 0; j < P.parties(); ++j)
    if (others[j]) put_open(x, j, w[j]);
  auto in = co_await P.exchange(make_outbox(w, others), others);
  auto rd = make_readers(in);
  co_return take_open(x, gk, rd, others);
}

Task<Bytes> agree_session_id(Protocol& P, const std::string& tag) {
  uint8_t mine[32];
  os_random(mine, 32);
  std::vector<Writer> w(P.parties());
  auto others = P.everyone_else();
  for (uint32_t j = 0; j < P.parties(); ++j)
    if (others[j]) w[j].raw(mine, 32);
  auto in = co_await P.exchange(make_outbox(w, others), others);
  Sha3_256 h;
  h.absorb_str("pqc_mpc/sid/");
  h.absorb(tag.data(), tag.size());
  h.absorb_u32(P.parties());
  for (uint32_t j = 0; j < P.parties(); ++j) {
    if (j == P.party()) {
      h.absorb(mine, 32);
    } else {
      check(in[j].size() == 32, ErrorCode::Format, "sid: bad contribution");
      h.absorb(in[j]);
    }
  }
  co_return h.digest();
}

// ---------------------------------------------------------------------- GMW

namespace {
// One circuit's evaluation state, advanced level by level so that several
// circuits can share rounds (gmw_eval_multi).
class GmwRun {
 public:
  GmwRun(uint32_t n, uint32_t me, const Block& delta, GmwJob job)
      : n_(n), me_(me), delta_(delta), c_(*job.circ), label_(std::move(job.label)), C_(job.simd) {
    const Circuit& c = c_;
    check(job.secret_inputs.size() == c.secret_in.size() && job.public_inputs.size() == c.public_in.size(),
          ErrorCode::BadArg, "gmw: wrong number of inputs");
    // ---- schedule: level = AND depth; interactive ANDs batched per level ----
    std::vector<uint32_t> lvl(c.num_wires, 0);
    std::vector<uint8_t> inter(c.gates.size(), 0);
    for (size_t gi = 0; gi < c.gates.size(); ++gi) {
      const Gate& g = c.gates[gi];
      uint32_t l = lvl[g.a];
      if (g.op != Op::NOT) l = std::max(l, lvl[g.b]);
      if (g.op == Op::AND && !c.is_public[g.a] && !c.is_public[g.b]) {
        inter[gi] = 1;
        ++l;
      }
      lvl[g.out] = l;
      max_lvl_ = std::max(max_lvl_, l);
    }
    local_.assign(max_lvl_ + 1, {});
    batch_.assign(max_lvl_ + 1, {});
    for (size_t gi = 0; gi < c.gates.size(); ++gi)
      (inter[gi] ? batch_ : local_)[lvl[c.gates[gi].out]].push_back(uint32_t(gi));

    // Execution steps: local gates of level L, then the AND batch of level L+1.
    // last_use_[w] = step index after which wire w can be freed.
    last_use_.assign(c.num_wires, 0);
    uint32_t step = 0;
    for (uint32_t L = 0; L <= max_lvl_; ++L) {
      for (uint32_t gi : local_[L]) {
        const Gate& g = c.gates[gi];
        last_use_[g.a] = step;
        if (g.op != Op::NOT) last_use_[g.b] = step;
        ++step;
      }
      if (L + 1 <= max_lvl_ && !batch_[L + 1].empty()) {
        for (uint32_t gi : batch_[L + 1]) {
          last_use_[c.gates[gi].a] = step;
          last_use_[c.gates[gi].b] = step;
        }
        ++step;
      }
    }
    for (uint32_t o : c.outputs) last_use_[o] = UINT32_MAX;

    sw_.resize(c.num_wires);
    pw_.resize(c.num_wires);
    pw_[0].assign(C_, 0);
    last_use_[0] = UINT32_MAX;
    for (size_t i = 0; i < c.secret_in.size(); ++i) {
      check(job.secret_inputs[i].size == C_, ErrorCode::BadArg, "gmw: secret input size");
      sw_[c.secret_in[i]] = std::move(job.secret_inputs[i]);
    }
    for (size_t i = 0; i < c.public_in.size(); ++i) {
      check(job.public_inputs[i].size() == C_, ErrorCode::BadArg, "gmw: public input size");
      pw_[c.public_in[i]] = std::move(job.public_inputs[i]);
    }
  }

  uint32_t max_level() const { return max_lvl_; }

  // Local gates of level L.
  void run_local(uint32_t L) {
    if (L > max_lvl_) return;
    const Circuit& c = c_;
    const size_t C = C_;
    for (uint32_t gi : local_[L]) {
      const Gate& g = c.gates[gi];
      const bool pa = c.is_public[g.a];
      if (g.op == Op::NOT) {
        if (pa) {
          pw_[g.out] = pw_[g.a];
          for (auto& v : pw_[g.out]) v ^= 1;
        } else {
          sw_[g.out] = sw_[g.a];
          for (size_t i = 0; i < C; ++i) sw_[g.out].xor_const(i, true, delta_);
        }
      } else {
        const bool pb = c.is_public[g.b];
        if (pa && pb) {
          pw_[g.out].resize(C);
          for (size_t i = 0; i < C; ++i)
            pw_[g.out][i] = g.op == Op::XOR ? pw_[g.a][i] ^ pw_[g.b][i] : pw_[g.a][i] & pw_[g.b][i];
        } else if (pa || pb) {
          const auto& pv = pa ? pw_[g.a] : pw_[g.b];
          sw_[g.out] = pa ? sw_[g.b] : sw_[g.a];
          if (g.op == Op::XOR)
            sw_[g.out].xor_public(pv, delta_);
          else
            sw_[g.out].and_public(pv);
        } else {
          check(g.op == Op::XOR, ErrorCode::State, "gmw: unexpected local AND");
          sw_[g.out] = sw_[g.a];
          sw_[g.out] ^= sw_[g.b];
        }
      }
      release(g.a);
      if (g.op != Op::NOT) release(g.b);
      ++step_;
    }
  }

  // The AND batch of level L (if any): draws its triples and returns the
  // masked values to open (empty sharing if there is no batch).
  BoolShares prepare_and(uint32_t L, CorrelatedRandomness& cr) {
    if (L > max_lvl_ || batch_[L].empty()) return BoolShares(n_, me_, 0);
    const auto& gs = batch_[L];
    const size_t m = gs.size(), C = C_;
    cr.and_triples(label_ + "/and/" + std::to_string(L), m * C, A_, B_, T_);
    BoolShares DE(n_, me_, 2 * m * C);
    for (size_t k = 0; k < m; ++k) {
      const Gate& g = c_.gates[gs[k]];
      for (size_t i = 0; i < C; ++i) {
        DE.set(k * C + i, sw_[g.a], i);
        DE.xor_elem(k * C + i, A_, k * C + i);
        DE.set((m + k) * C + i, sw_[g.b], i);
        DE.xor_elem((m + k) * C + i, B_, k * C + i);
      }
    }
    return DE;
  }

  // Finishes the AND batch of level L from the opened values de[off...].
  void finish_and(uint32_t L, const std::vector<uint8_t>& de, size_t off) {
    if (L > max_lvl_ || batch_[L].empty()) return;
    const auto& gs = batch_[L];
    const size_t m = gs.size(), C = C_;
    for (size_t k = 0; k < m; ++k) {
      const Gate& g = c_.gates[gs[k]];
      BoolShares z(n_, me_, C);
      for (size_t i = 0; i < C; ++i) {
        const size_t t = k * C + i;
        const bool d = de[off + t], e = de[off + m * C + t];
        z.set(i, T_, t);
        if (d) z.xor_elem(i, B_, t);
        if (e) z.xor_elem(i, A_, t);
        z.xor_const(i, d && e, delta_);
      }
      sw_[g.out] = std::move(z);
    }
    for (uint32_t gi : gs) {
      release(c_.gates[gi].a);
      release(c_.gates[gi].b);
    }
    ++step_;
    A_ = B_ = T_ = BoolShares();
  }

  std::vector<BoolShares> outputs() {
    std::vector<BoolShares> out;
    out.reserve(c_.outputs.size());
    for (uint32_t o : c_.outputs) {
      if (c_.is_public[o])
        out.push_back(BoolShares::from_public(n_, me_, pw_[o], delta_));
      else
        out.push_back(sw_[o]);
    }
    return out;
  }

 private:
  void release(uint32_t w) {
    if (last_use_[w] == step_) {
      sw_[w] = BoolShares();
      std::vector<uint8_t>().swap(pw_[w]);
    }
  }

  uint32_t n_, me_;
  Block delta_;
  const Circuit& c_;
  std::string label_;
  size_t C_;
  uint32_t max_lvl_ = 0;
  uint32_t step_ = 0;
  std::vector<std::vector<uint32_t>> local_, batch_;
  std::vector<uint32_t> last_use_;
  std::vector<BoolShares> sw_;
  std::vector<std::vector<uint8_t>> pw_;
  BoolShares A_, B_, T_;
};
}  // namespace

Task<std::vector<std::vector<BoolShares>>> gmw_eval_multi(Protocol& P, CorrelatedRandomness& cr,
                                                          std::vector<GmwJob> jobs) {
  const uint32_t n = P.parties(), me = P.party();
  const GlobalKeys& gk = cr.global_keys();
  std::vector<std::unique_ptr<GmwRun>> runs;
  uint32_t max_lvl = 0;
  for (auto& j : jobs) {
    runs.push_back(std::make_unique<GmwRun>(n, me, gk.delta, std::move(j)));
    max_lvl = std::max(max_lvl, runs.back()->max_level());
  }
  for (uint32_t L = 0; L <= max_lvl; ++L) {
    for (auto& r : runs) r->run_local(L);
    if (L + 1 > max_lvl) break;
    // All circuits' AND gates of level L+1 are opened in one round.
    std::vector<BoolShares> de(runs.size());
    std::vector<const BoolShares*> parts;
    size_t total = 0;
    for (size_t k = 0; k < runs.size(); ++k) {
      de[k] = runs[k]->prepare_and(L + 1, cr);
      parts.push_back(&de[k]);
      total += de[k].size;
    }
    if (total == 0) continue;
    const auto opened = co_await open_to_all(P, gk, BoolShares::concat(parts));
    size_t off = 0;
    for (size_t k = 0; k < runs.size(); ++k) {
      runs[k]->finish_and(L + 1, opened, off);
      off += de[k].size;
    }
  }
  std::vector<std::vector<BoolShares>> out;
  for (auto& r : runs) out.push_back(r->outputs());
  co_return out;
}

Task<std::vector<BoolShares>> gmw_eval(Protocol& P, CorrelatedRandomness& cr, std::string label, const Circuit& c,
                                       std::vector<BoolShares> secret_inputs,
                                       std::vector<std::vector<uint8_t>> public_inputs, size_t C) {
  std::vector<GmwJob> jobs(1);
  jobs[0] = GmwJob{&c, std::move(secret_inputs), std::move(public_inputs), C, std::move(label)};
  auto out = co_await gmw_eval_multi(P, cr, std::move(jobs));
  co_return std::move(out[0]);
}

Task<void> bounded_edabits(Protocol& P, CorrelatedRandomness& cr, std::string label, uint32_t modulus,
                           uint32_t nbits, uint32_t bound, size_t count, ArithShares& value,
                           std::vector<BoolShares>& bits) {
  check(bound < (1u << nbits), ErrorCode::BadArg, "bounded_edabits: bound too large");
  const GlobalKeys& gk = cr.global_keys();
  Builder b;
  auto r = b.secrets(nbits);
  b.output(b.NOT(b.geq_const(r, uint64_t(bound) + 1)));
  const Circuit circ = b.finish();

  std::vector<const ArithShares*> vparts;
  std::vector<ArithShares> vstore;
  std::vector<std::vector<BoolShares>> bstore;
  vstore.reserve(64);
  bstore.reserve(64);
  size_t have = 0;
  const double accept = double(bound + 1) / double(1u << nbits);
  for (int attempt = 0; have < count; ++attempt) {
    check(attempt < 64, ErrorCode::Crypto, "bounded_edabits: too many rounds");
    const size_t need = count - have;
    const size_t cand = size_t(double(need) / accept * 1.15) + 64;
    ArithShares v;
    std::vector<BoolShares> bs;
    const std::string lbl = label + "/cand/" + std::to_string(attempt);
    cr.edabits(lbl, modulus, nbits, cand, v, bs);
    auto valid = co_await gmw_eval(P, cr, lbl + "/check", circ, bs, {}, cand);
    auto ok = co_await open_to_all(P, gk, valid[0]);
    std::vector<size_t> idx;
    for (size_t i = 0; i < cand && idx.size() < need; ++i)
      if (ok[i]) idx.push_back(i);
    vstore.push_back(v.gather(idx));
    std::vector<BoolShares> sel;
    for (auto& x : bs) sel.push_back(x.gather(idx));
    bstore.push_back(std::move(sel));
    have += idx.size();
  }
  for (auto& v : vstore) vparts.push_back(&v);
  value = ArithShares::concat(vparts);
  bits.clear();
  for (uint32_t k = 0; k < nbits; ++k) {
    std::vector<const BoolShares*> parts;
    for (auto& s : bstore) parts.push_back(&s[k]);
    bits.push_back(BoolShares::concat(parts));
  }
  co_return;
}

}  // namespace pqc_mpc
