// Boolean circuits: representation, a builder with constant folding and
// integer gadgets, and a bitsliced plaintext evaluator (used in tests).
#pragma once

#include "pqc_mpc/common.h"

namespace pqc_mpc {

enum class Op : uint8_t { XOR = 0, AND = 1, NOT = 2 };

struct Gate {
  Op op;
  uint32_t a, b, out;  // b unused for NOT
};

struct Circuit {
  uint32_t num_wires = 1;            // wire 0 is the constant 0
  std::vector<uint32_t> secret_in;   // secret (shared) input wires, in order
  std::vector<uint32_t> public_in;   // public input wires, in order
  std::vector<uint32_t> outputs;     // output wires, in order
  std::vector<Gate> gates;           // topological order
  std::vector<uint8_t> is_public;    // per wire: value depends only on public inputs

  size_t and_count() const;          // AND gates with two secret inputs (interactive in GMW)
  size_t garbled_and_count() const;  // all AND gates (each costs a garbled table)
  size_t and_depth() const;
};

class Builder {
 public:
  // A wire handle: id >= 0 is a circuit wire, -1 is constant 0, -2 constant 1.
  struct W {
    int32_t v;
    bool is_const() const { return v < 0; }
    bool const_val() const { return v == -2; }
    bool operator==(const W& o) const { return v == o.v; }
  };
  using Bits = std::vector<W>;  // little-endian

  static constexpr W ZERO{-1};
  static constexpr W ONE{-2};
  static W konst(bool b) { return b ? ONE : ZERO; }

  Builder();
  W secret();
  W pub();
  Bits secrets(size_t n);
  Bits pubs(size_t n);

  W XOR(W a, W b);
  W AND(W a, W b);
  W NOT(W a);
  W OR(W a, W b) { return NOT(AND(NOT(a), NOT(b))); }

  void output(W w);
  void output(const Bits& b) {
    for (auto w : b) output(w);
  }
  Circuit finish();

  // ---- integer gadgets (unsigned, little-endian, operands zero-extended) ----
  static Bits constant(uint64_t v, size_t width);
  static Bits resize(Bits a, size_t width);
  // a + b + cin modulo 2^width; *cout receives the carry out if requested.
  Bits add(const Bits& a, const Bits& b, size_t width, W cin = ZERO, W* cout = nullptr);
  // a - b modulo 2^width; *borrow receives [a < b] if requested.
  Bits sub(const Bits& a, const Bits& b, size_t width, W* borrow = nullptr);
  // [a < b] using only the borrow chain (width = max of operand widths).
  W less_than(const Bits& a, const Bits& b);
  // [a >= c] for a constant c.
  W geq_const(const Bits& a, uint64_t c);
  // sel ? t : f
  Bits mux(W sel, const Bits& t, const Bits& f);
  Bits and_bit(const Bits& a, W b);
  Bits bnot(const Bits& a);

 private:
  W emit(Op op, uint32_t a, uint32_t b);
  uint32_t new_wire(bool is_public);
  Circuit c_;
};

// Bitsliced plaintext evaluation: each uint64_t carries 64 independent instances.
std::vector<uint64_t> eval_plain(const Circuit& c, const std::vector<uint64_t>& secret_vals,
                                 const std::vector<uint64_t>& public_vals);

}  // namespace pqc_mpc
