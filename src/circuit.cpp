#include "pqc_mpc/circuit.h"

#include <algorithm>

namespace pqc_mpc {

size_t Circuit::and_count() const {
  size_t n = 0;
  for (auto& g : gates)
    if (g.op == Op::AND && !is_public[g.a] && !is_public[g.b]) ++n;
  return n;
}

size_t Circuit::garbled_and_count() const {
  size_t n = 0;
  for (auto& g : gates) n += g.op == Op::AND;
  return n;
}

size_t Circuit::and_depth() const {
  std::vector<uint32_t> lvl(num_wires, 0);
  uint32_t mx = 0;
  for (auto& g : gates) {
    uint32_t l = lvl[g.a];
    if (g.op != Op::NOT) l = std::max(l, lvl[g.b]);
    if (g.op == Op::AND && !is_public[g.a] && !is_public[g.b]) ++l;
    lvl[g.out] = l;
    mx = std::max(mx, l);
  }
  return mx;
}

Builder::Builder() { c_.is_public.push_back(1); }

uint32_t Builder::new_wire(bool is_public) {
  c_.is_public.push_back(is_public ? 1 : 0);
  return c_.num_wires++;
}

Builder::W Builder::secret() {
  uint32_t id = new_wire(false);
  c_.secret_in.push_back(id);
  return W{int32_t(id)};
}

Builder::W Builder::pub() {
  uint32_t id = new_wire(true);
  c_.public_in.push_back(id);
  return W{int32_t(id)};
}

Builder::Bits Builder::secrets(size_t n) {
  Bits b(n);
  for (auto& w : b) w = secret();
  return b;
}

Builder::Bits Builder::pubs(size_t n) {
  Bits b(n);
  for (auto& w : b) w = pub();
  return b;
}

Builder::W Builder::emit(Op op, uint32_t a, uint32_t b) {
  bool pub = c_.is_public[a] && (op == Op::NOT || c_.is_public[b]);
  uint32_t out = new_wire(pub);
  c_.gates.push_back(Gate{op, a, b, out});
  return W{int32_t(out)};
}

Builder::W Builder::XOR(W a, W b) {
  if (a.is_const()) return a.const_val() ? NOT(b) : b;
  if (b.is_const()) return b.const_val() ? NOT(a) : a;
  if (a == b) return ZERO;
  return emit(Op::XOR, uint32_t(a.v), uint32_t(b.v));
}

Builder::W Builder::AND(W a, W b) {
  if (a.is_const()) return a.const_val() ? b : ZERO;
  if (b.is_const()) return b.const_val() ? a : ZERO;
  if (a == b) return a;
  return emit(Op::AND, uint32_t(a.v), uint32_t(b.v));
}

Builder::W Builder::NOT(W a) {
  if (a.is_const()) return konst(!a.const_val());
  return emit(Op::NOT, uint32_t(a.v), 0);
}

void Builder::output(W w) {
  if (w == ZERO) {
    c_.outputs.push_back(0);
  } else if (w == ONE) {
    c_.outputs.push_back(uint32_t(emit(Op::NOT, 0, 0).v));
  } else {
    c_.outputs.push_back(uint32_t(w.v));
  }
}

Circuit Builder::finish() { return std::move(c_); }

Builder::Bits Builder::constant(uint64_t v, size_t width) {
  Bits b(width);
  for (size_t i = 0; i < width; ++i) b[i] = konst((v >> i) & 1);
  return b;
}

Builder::Bits Builder::resize(Bits a, size_t width) {
  a.resize(width, ZERO);
  return a;
}

Builder::Bits Builder::add(const Bits& a0, const Bits& b0, size_t width, W cin, W* cout) {
  Bits a = resize(a0, width), b = resize(b0, width), s(width);
  W c = cin;
  for (size_t i = 0; i < width; ++i) {
    W ac = XOR(a[i], c);
    s[i] = XOR(ac, b[i]);
    if (i + 1 < width || cout) c = XOR(c, AND(ac, XOR(b[i], c)));
  }
  if (cout) *cout = c;
  return s;
}

Builder::Bits Builder::sub(const Bits& a, const Bits& b, size_t width, W* borrow) {
  W carry;
  Bits d = add(a, bnot(resize(b, width)), width, ONE, borrow ? &carry : nullptr);
  if (borrow) *borrow = NOT(carry);
  return d;
}

Builder::W Builder::less_than(const Bits& a0, const Bits& b0) {
  size_t width = std::max(a0.size(), b0.size());
  Bits a = resize(a0, width), b = bnot(resize(b0, width));
  W c = ONE;  // a + ~b + 1: carry out == [a >= b]
  for (size_t i = 0; i < width; ++i) c = XOR(c, AND(XOR(a[i], c), XOR(b[i], c)));
  return NOT(c);
}

Builder::W Builder::geq_const(const Bits& a, uint64_t c) {
  if (c == 0) return ONE;
  if (a.size() < 64 && c >= (uint64_t(1) << a.size())) return ZERO;
  return NOT(less_than(a, constant(c, a.size())));
}

Builder::Bits Builder::mux(W sel, const Bits& t, const Bits& f) {
  size_t width = std::max(t.size(), f.size());
  Bits tt = resize(t, width), ff = resize(f, width), r(width);
  for (size_t i = 0; i < width; ++i) r[i] = XOR(ff[i], AND(sel, XOR(tt[i], ff[i])));
  return r;
}

Builder::Bits Builder::and_bit(const Bits& a, W b) {
  Bits r(a.size());
  for (size_t i = 0; i < a.size(); ++i) r[i] = AND(a[i], b);
  return r;
}

Builder::Bits Builder::bnot(const Bits& a) {
  Bits r(a.size());
  for (size_t i = 0; i < a.size(); ++i) r[i] = NOT(a[i]);
  return r;
}

std::vector<uint64_t> eval_plain(const Circuit& c, const std::vector<uint64_t>& sv, const std::vector<uint64_t>& pv) {
  check(sv.size() == c.secret_in.size() && pv.size() == c.public_in.size(), ErrorCode::BadArg,
        "eval_plain: wrong input count");
  std::vector<uint64_t> w(c.num_wires, 0);
  for (size_t i = 0; i < sv.size(); ++i) w[c.secret_in[i]] = sv[i];
  for (size_t i = 0; i < pv.size(); ++i) w[c.public_in[i]] = pv[i];
  for (auto& g : c.gates) {
    switch (g.op) {
      case Op::XOR:
        w[g.out] = w[g.a] ^ w[g.b];
        break;
      case Op::AND:
        w[g.out] = w[g.a] & w[g.b];
        break;
      case Op::NOT:
        w[g.out] = ~w[g.a];
        break;
    }
  }
  std::vector<uint64_t> out(c.outputs.size());
  for (size_t i = 0; i < out.size(); ++i) out[i] = w[c.outputs[i]];
  return out;
}

}  // namespace pqc_mpc
