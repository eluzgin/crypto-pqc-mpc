#include "pqc_mpc/mpc.h"

#include <algorithm>

#include "pqc_mpc/keccak.h"

namespace pqc_mpc {

// ------------------------------------------------------------------ opening

void put_open(const BoolShares& x, uint32_t to, Writer& w) {
  w.u64(x.size);
  w.bits_raw(x.bit.data(), x.size);
  w.raw(sha3_256(x.mac.data() + size_t(to) * x.size, x.size * kBlockBytes).data(), 32);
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

Task<std::vector<BoolShares>> gmw_eval(Protocol& P, CorrelatedRandomness& cr, std::string label, const Circuit& c,
                                       std::vector<BoolShares> secret_inputs,
                                       std::vector<std::vector<uint8_t>> public_inputs, size_t C) {
  const uint32_t n = P.parties(), me = P.party();
  const GlobalKeys& gk = cr.global_keys();
  const Block& delta = gk.delta;
  check(secret_inputs.size() == c.secret_in.size() && public_inputs.size() == c.public_in.size(), ErrorCode::BadArg,
        "gmw: wrong number of inputs");

  // ---- schedule: level = AND depth; interactive ANDs batched per level ----
  std::vector<uint32_t> lvl(c.num_wires, 0);
  std::vector<uint8_t> inter(c.gates.size(), 0);
  uint32_t max_lvl = 0;
  for (size_t gi = 0; gi < c.gates.size(); ++gi) {
    const Gate& g = c.gates[gi];
    uint32_t l = lvl[g.a];
    if (g.op != Op::NOT) l = std::max(l, lvl[g.b]);
    if (g.op == Op::AND && !c.is_public[g.a] && !c.is_public[g.b]) {
      inter[gi] = 1;
      ++l;
    }
    lvl[g.out] = l;
    max_lvl = std::max(max_lvl, l);
  }
  std::vector<std::vector<uint32_t>> local(max_lvl + 1), batch(max_lvl + 1);
  for (size_t gi = 0; gi < c.gates.size(); ++gi) (inter[gi] ? batch : local)[lvl[c.gates[gi].out]].push_back(uint32_t(gi));

  // Execution steps: local gates of level L, then the AND batch of level L+1.
  // last_use[w] = step index after which wire w can be freed.
  std::vector<uint32_t> last_use(c.num_wires, 0);
  uint32_t step = 0;
  for (uint32_t L = 0; L <= max_lvl; ++L) {
    for (uint32_t gi : local[L]) {
      const Gate& g = c.gates[gi];
      last_use[g.a] = step;
      if (g.op != Op::NOT) last_use[g.b] = step;
      ++step;
    }
    if (L + 1 <= max_lvl && !batch[L + 1].empty()) {
      for (uint32_t gi : batch[L + 1]) {
        last_use[c.gates[gi].a] = step;
        last_use[c.gates[gi].b] = step;
      }
      ++step;
    }
  }
  for (uint32_t o : c.outputs) last_use[o] = UINT32_MAX;

  std::vector<BoolShares> sw(c.num_wires);
  std::vector<std::vector<uint8_t>> pw(c.num_wires);
  pw[0].assign(C, 0);
  last_use[0] = UINT32_MAX;
  for (size_t i = 0; i < c.secret_in.size(); ++i) {
    check(secret_inputs[i].size == C, ErrorCode::BadArg, "gmw: secret input size");
    sw[c.secret_in[i]] = std::move(secret_inputs[i]);
  }
  for (size_t i = 0; i < c.public_in.size(); ++i) {
    check(public_inputs[i].size() == C, ErrorCode::BadArg, "gmw: public input size");
    pw[c.public_in[i]] = std::move(public_inputs[i]);
  }
  auto release = [&](uint32_t w, uint32_t s) {
    if (last_use[w] == s) {
      sw[w] = BoolShares();
      std::vector<uint8_t>().swap(pw[w]);
    }
  };

  step = 0;
  for (uint32_t L = 0; L <= max_lvl; ++L) {
    for (uint32_t gi : local[L]) {
      const Gate& g = c.gates[gi];
      const bool pa = c.is_public[g.a];
      if (g.op == Op::NOT) {
        if (pa) {
          pw[g.out] = pw[g.a];
          for (auto& v : pw[g.out]) v ^= 1;
        } else {
          sw[g.out] = sw[g.a];
          for (size_t i = 0; i < C; ++i) sw[g.out].xor_const(i, true, delta);
        }
      } else {
        const bool pb = c.is_public[g.b];
        if (pa && pb) {
          pw[g.out].resize(C);
          for (size_t i = 0; i < C; ++i)
            pw[g.out][i] = g.op == Op::XOR ? pw[g.a][i] ^ pw[g.b][i] : pw[g.a][i] & pw[g.b][i];
        } else if (pa || pb) {
          const auto& pv = pa ? pw[g.a] : pw[g.b];
          sw[g.out] = pa ? sw[g.b] : sw[g.a];
          if (g.op == Op::XOR)
            sw[g.out].xor_public(pv, delta);
          else
            sw[g.out].and_public(pv);
        } else {
          check(g.op == Op::XOR, ErrorCode::State, "gmw: unexpected local AND");
          sw[g.out] = sw[g.a];
          sw[g.out] ^= sw[g.b];
        }
      }
      release(g.a, step);
      if (g.op != Op::NOT) release(g.b, step);
      ++step;
    }
    if (L + 1 > max_lvl || batch[L + 1].empty()) continue;

    const auto& gs = batch[L + 1];
    const size_t m = gs.size();
    BoolShares A, B, Ct;
    cr.and_triples(label + "/and/" + std::to_string(L + 1), m * C, A, B, Ct);
    BoolShares DE(n, me, 2 * m * C);
    for (size_t k = 0; k < m; ++k) {
      const Gate& g = c.gates[gs[k]];
      for (size_t i = 0; i < C; ++i) {
        DE.set(k * C + i, sw[g.a], i);
        DE.xor_elem(k * C + i, A, k * C + i);
        DE.set((m + k) * C + i, sw[g.b], i);
        DE.xor_elem((m + k) * C + i, B, k * C + i);
      }
    }
    auto de = co_await open_to_all(P, gk, DE);
    for (size_t k = 0; k < m; ++k) {
      const Gate& g = c.gates[gs[k]];
      BoolShares z(n, me, C);
      for (size_t i = 0; i < C; ++i) {
        const size_t t = k * C + i;
        const bool d = de[t], e = de[m * C + t];
        z.set(i, Ct, t);
        if (d) z.xor_elem(i, B, t);
        if (e) z.xor_elem(i, A, t);
        z.xor_const(i, d && e, delta);
      }
      sw[g.out] = std::move(z);
    }
    for (uint32_t gi : gs) {
      release(c.gates[gi].a, step);
      release(c.gates[gi].b, step);
    }
    ++step;
  }

  std::vector<BoolShares> out;
  out.reserve(c.outputs.size());
  for (uint32_t o : c.outputs) {
    if (c.is_public[o])
      out.push_back(BoolShares::from_public(n, me, pw[o], delta));
    else
      out.push_back(sw[o]);
  }
  co_return out;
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
