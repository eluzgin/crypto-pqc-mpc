#include "pqc_mpc/garble.h"

#include "pqc_mpc/keccak.h"

namespace pqc_mpc {

namespace {

// Row pad: H(sid, j, gate, row, La, Lb) expanded to `len` bytes.
void row_pad(const Bytes& sid, uint32_t j, uint32_t gate, uint8_t row, const Block& la, const Block& lb, uint8_t* out,
             size_t len) {
  Shake256 h;
  h.absorb_str("pqc_mpc/gc/row");
  h.absorb(sid);
  h.absorb_u32(j);
  h.absorb_u32(gate);
  h.absorb_u8(row);
  h.absorb(la.w, kBlockBytes);
  h.absorb(lb.w, kBlockBytes);
  h.squeeze(out, len);
}

}  // namespace

Block GarbledCircuit::output_string(const Bytes& sid, uint32_t j, const Block& label) {
  Shake256 h;
  h.absorb_str("pqc_mpc/gc/out");
  h.absorb(sid);
  h.absorb_u32(j);
  h.absorb(label.w, kBlockBytes);
  Block r;
  h.squeeze(r.w, kBlockBytes);
  return r;
}

Task<void> garble_offline(Protocol& P, CorrelatedRandomness& cr, std::string label,
                          std::shared_ptr<const Circuit> circp, const BoolShares& shared_inputs, GarbledCircuit& gc) {
  const Circuit& c = *circp;
  const uint32_t n = P.parties(), me = P.party();
  const GlobalKeys& gk = cr.global_keys();
  const Block& delta = gk.delta;
  check(c.outputs.size() == 1, ErrorCode::BadArg, "garble: circuit must have one output");
  check(shared_inputs.size == c.secret_in.size(), ErrorCode::BadArg, "garble: wrong number of shared inputs");
  for (auto& g : c.gates) check(g.a != 0 && (g.op == Op::NOT || g.b != 0), ErrorCode::BadArg, "garble: constant wire");

  gc.circ = circp;
  gc.n = n;
  gc.me = me;
  {
    Sha3_256 h;
    h.absorb_str("pqc_mpc/gc/sid");
    h.absorb(label.data(), label.size());
    gc.sid = h.digest();
  }

  std::vector<uint32_t> and_gates;
  for (uint32_t gi = 0; gi < c.gates.size(); ++gi)
    if (c.gates[gi].op == Op::AND) and_gates.push_back(gi);
  const size_t nand = and_gates.size();
  const size_t nsec = c.secret_in.size(), npub = c.public_in.size();

  // ---- wire masks and (garbler) zero-labels ----
  BoolShares mask(n, me, c.num_wires);
  BoolShares fresh = cr.random_bits(label + "/masks", nsec + npub + nand);
  size_t fi = 0;
  for (uint32_t w : c.secret_in) mask.set(w, fresh, fi++);
  for (uint32_t w : c.public_in) mask.set(w, fresh, fi++);
  for (uint32_t gi : and_gates) mask.set(c.gates[gi].out, fresh, fi++);

  const bool garbler = me != 0;
  std::vector<Block> L0;
  if (garbler) {
    L0.resize(c.num_wires);
    Prg prg;
    for (uint32_t w : c.secret_in) prg.fill(L0[w].w, kBlockBytes);
    for (uint32_t w : c.public_in) prg.fill(L0[w].w, kBlockBytes);
    for (uint32_t gi : and_gates) prg.fill(L0[c.gates[gi].out].w, kBlockBytes);
  }
  for (auto& g : c.gates) {
    if (g.op == Op::XOR) {
      mask.set(g.out, mask, g.a);
      mask.xor_elem(g.out, mask, g.b);
      if (garbler) L0[g.out] = L0[g.a] ^ L0[g.b];
    } else if (g.op == Op::NOT) {
      mask.set(g.out, mask, g.a);
      mask.xor_const(g.out, true, delta);
      if (garbler) L0[g.out] = L0[g.a];
    }
  }

  // ---- round A: Beaver openings for the AND masks, mask openings, d_w ----
  BoolShares A, B, Ct;
  cr.and_triples(label + "/triples", nand, A, B, Ct);
  const uint32_t out_w = c.outputs[0];
  BoolShares open(n, me, 2 * nand + npub + 1 + nsec);
  for (size_t k = 0; k < nand; ++k) {
    const Gate& g = c.gates[and_gates[k]];
    open.set(k, mask, g.a);
    open.xor_elem(k, A, k);
    open.set(nand + k, mask, g.b);
    open.xor_elem(nand + k, B, k);
  }
  for (size_t i = 0; i < npub; ++i) open.set(2 * nand + i, mask, c.public_in[i]);
  open.set(2 * nand + npub, mask, out_w);
  for (size_t i = 0; i < nsec; ++i) {
    const size_t t = 2 * nand + npub + 1 + i;
    open.set(t, shared_inputs, i);
    open.xor_elem(t, mask, c.secret_in[i]);
  }
  auto opened = co_await open_to_all(P, gk, open);
  gc.pub_mask.assign(opened.begin() + 2 * nand, opened.begin() + 2 * nand + npub);
  gc.out_mask = opened[2 * nand + npub];
  std::vector<uint8_t> sec_d(opened.begin() + 2 * nand + npub + 1, opened.end());

  // r_{uv} = lambda_a lambda_b ^ v lambda_a ^ u lambda_b ^ uv ^ lambda_out
  BoolShares R(n, me, 4 * nand);
  for (size_t k = 0; k < nand; ++k) {
    const Gate& g = c.gates[and_gates[k]];
    const bool d = opened[k], e = opened[nand + k];
    BoolShares sigma(n, me, 1);
    sigma.set(0, Ct, k);
    if (d) sigma.xor_elem(0, B, k);
    if (e) sigma.xor_elem(0, A, k);
    sigma.xor_const(0, d && e, delta);
    for (int u = 0; u < 2; ++u)
      for (int v = 0; v < 2; ++v) {
        const size_t idx = 4 * k + 2 * u + v;
        R.set(idx, sigma, 0);
        if (u) R.xor_elem(idx, mask, g.b);
        if (v) R.xor_elem(idx, mask, g.a);
        R.xor_elem(idx, mask, g.out);
        R.xor_const(idx, u && v, delta);
      }
  }

  // ---- round B: garblers send tables and shared-input labels to P_0 ----
  const size_t row_len = 1 + size_t(n) * kBlockBytes;
  std::vector<Writer> w(n);
  if (garbler) {
    Bytes table(nand * 4 * row_len);
    std::vector<uint8_t> pad(row_len);
    for (size_t k = 0; k < nand; ++k) {
      const Gate& g = c.gates[and_gates[k]];
      for (int u = 0; u < 2; ++u)
        for (int v = 0; v < 2; ++v) {
          const size_t idx = 4 * k + 2 * u + v;
          uint8_t* row = table.data() + idx * row_len;
          const bool rb = R.bit[idx];
          row[0] = rb;
          Block X = L0[g.out] ^ masked(rb, delta);
          for (uint32_t k2 = 0; k2 < n; ++k2) {
            if (k2 == me) continue;
            std::memcpy(row + 1 + k2 * kBlockBytes, R.M(k2, idx).w, kBlockBytes);
            X ^= R.K(k2, idx);
          }
          std::memcpy(row + 1 + me * kBlockBytes, X.w, kBlockBytes);
          row_pad(gc.sid, me, uint32_t(k), uint8_t(2 * u + v), L0[g.a] ^ masked(u, delta), L0[g.b] ^ masked(v, delta),
                  pad.data(), row_len);
          for (size_t t = 0; t < row_len; ++t) row[t] ^= pad[t];
        }
    }
    w[0].bytes(table);
    for (size_t i = 0; i < nsec; ++i) {
      Block l = L0[c.secret_in[i]] ^ masked(sec_d[i], delta);
      w[0].raw(l.w, kBlockBytes);
    }
    gc.pub_L0.resize(npub);
    for (size_t i = 0; i < npub; ++i) gc.pub_L0[i] = L0[c.public_in[i]];
    gc.out_R0 = GarbledCircuit::output_string(gc.sid, me, L0[out_w]);
    gc.out_R1 = GarbledCircuit::output_string(gc.sid, me, L0[out_w] ^ delta);
  }
  auto in = co_await P.exchange(make_outbox(w, garbler ? P.only(0) : P.nobody()),
                                garbler ? P.nobody() : P.everyone_else());
  if (!garbler) {
    gc.tables.assign(n, Bytes{});
    gc.sec_lab.assign(n, std::vector<Block>{});
    for (uint32_t j = 1; j < n; ++j) {
      Reader rd(in[j]);
      gc.tables[j] = rd.bytes();
      check(gc.tables[j].size() == nand * 4 * row_len, ErrorCode::Abort, "garble: bad table size");
      gc.sec_lab[j].resize(nsec);
      for (size_t i = 0; i < nsec; ++i) rd.raw(gc.sec_lab[j][i].w, kBlockBytes);
      rd.expect_done();
    }
    gc.rshares = std::move(R);
    gc.sec_d = std::move(sec_d);
  }
  co_return;
}

Bytes garbler_public_labels(const GarbledCircuit& gc, const GlobalKeys& gk, const std::vector<uint8_t>& pub) {
  check(gc.me != 0, ErrorCode::State, "only garblers send labels");
  check(pub.size() == gc.pub_L0.size(), ErrorCode::BadArg, "wrong number of public inputs");
  Writer w;
  for (size_t i = 0; i < pub.size(); ++i) {
    Block l = gc.pub_L0[i] ^ masked((pub[i] ^ gc.pub_mask[i]) & 1, gk.delta);
    w.raw(l.w, kBlockBytes);
  }
  return w.take();
}

GarbledOutput garbled_evaluate(const GarbledCircuit& gc, const GlobalKeys& gk, const std::vector<uint8_t>& pub,
                               const std::vector<Bytes>& labels) {
  check(gc.me == 0, ErrorCode::State, "only party 0 evaluates");
  const Circuit& c = *gc.circ;
  const uint32_t n = gc.n;
  const size_t W = c.num_wires;
  check(pub.size() == c.public_in.size(), ErrorCode::BadArg, "wrong number of public inputs");
  std::vector<uint8_t> d(W, 0);
  std::vector<Block> lab(size_t(n) * W);  // lab[j*W + w]
  for (size_t i = 0; i < c.secret_in.size(); ++i) {
    d[c.secret_in[i]] = gc.sec_d[i];
    for (uint32_t j = 1; j < n; ++j) lab[j * W + c.secret_in[i]] = gc.sec_lab[j][i];
  }
  for (uint32_t j = 1; j < n; ++j) {
    Reader rd(labels[j]);
    for (size_t i = 0; i < c.public_in.size(); ++i) rd.raw(lab[j * W + c.public_in[i]].w, kBlockBytes);
    rd.expect_done();
  }
  for (size_t i = 0; i < c.public_in.size(); ++i) d[c.public_in[i]] = (pub[i] ^ gc.pub_mask[i]) & 1;

  const size_t row_len = 1 + size_t(n) * kBlockBytes;
  std::vector<uint8_t> rows(size_t(n) * row_len);
  uint32_t k = 0;
  for (auto& g : c.gates) {
    if (g.op == Op::XOR) {
      d[g.out] = d[g.a] ^ d[g.b];
      for (uint32_t j = 1; j < n; ++j) lab[j * W + g.out] = lab[j * W + g.a] ^ lab[j * W + g.b];
    } else if (g.op == Op::NOT) {
      d[g.out] = d[g.a];
      for (uint32_t j = 1; j < n; ++j) lab[j * W + g.out] = lab[j * W + g.a];
    } else {
      const uint8_t u = d[g.a], v = d[g.b];
      const uint8_t rowi = uint8_t(2 * u + v);
      const size_t idx = 4 * size_t(k) + rowi;
      uint8_t dout = gc.rshares.bit[idx];
      for (uint32_t j = 1; j < n; ++j) {
        uint8_t* row = rows.data() + j * row_len;
        std::memcpy(row, gc.tables[j].data() + idx * row_len, row_len);
        std::vector<uint8_t> pad(row_len);
        row_pad(gc.sid, j, k, rowi, lab[j * W + g.a], lab[j * W + g.b], pad.data(), row_len);
        for (size_t t = 0; t < row_len; ++t) row[t] ^= pad[t];
        check(row[0] <= 1, ErrorCode::Abort, "garbled row: bad share bit");
        Block m0;
        std::memcpy(m0.w, row + 1, kBlockBytes);  // M_0[r^j]
        if (m0 != (gc.rshares.K(j, idx) ^ masked(row[0], gk.delta)))
          fail(ErrorCode::Abort, "garbled row: MAC check failed for garbler " + std::to_string(j));
        dout ^= row[0];
      }
      for (uint32_t j = 1; j < n; ++j) {
        Block l;
        std::memcpy(l.w, rows.data() + j * row_len + 1 + j * kBlockBytes, kBlockBytes);  // X^j
        l ^= gc.rshares.M(j, idx);                                                       // M_j[r^0]
        for (uint32_t k2 = 1; k2 < n; ++k2) {
          if (k2 == j) continue;
          Block mk;
          std::memcpy(mk.w, rows.data() + k2 * row_len + 1 + j * kBlockBytes, kBlockBytes);  // M_j[r^k2]
          l ^= mk;
        }
        lab[j * W + g.out] = l;
      }
      d[g.out] = dout;
      ++k;
    }
  }
  const uint32_t o = c.outputs[0];
  GarbledOutput res;
  res.masked = d[o];
  res.value = d[o] ^ gc.out_mask;
  res.out_strings.resize(n);
  for (uint32_t j = 1; j < n; ++j) res.out_strings[j] = GarbledCircuit::output_string(gc.sid, j, lab[j * W + o]);
  return res;
}

}  // namespace pqc_mpc
