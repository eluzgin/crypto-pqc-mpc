// MPC building blocks over authenticated shares:
//  * checked openings (shares + digest of MACs; the receiver verifies the
//    BDOZ relation with its keys and aborts on mismatch),
//  * session-id agreement,
//  * SIMD GMW evaluation of a Boolean circuit with Beaver AND triples
//    (one round per AND layer), with public inputs evaluated locally.
#pragma once

#include "pqc_mpc/circuit.h"
#include "pqc_mpc/dealer.h"
#include "pqc_mpc/protocol.h"

namespace pqc_mpc {

// Low-level opening helpers. `put_open` appends my share (and the digest of
// my MACs under the recipient's key) to the message for `to`; `take_open`
// reads every sender in `from` and returns the opened values.
void put_open(const BoolShares& x, uint32_t to, Writer& w);
std::vector<uint8_t> take_open(const BoolShares& x, const GlobalKeys& gk, std::vector<Reader>& rd,
                               const std::vector<bool>& from);
void put_open(const ArithShares& x, uint32_t to, Writer& w);
std::vector<uint32_t> take_open(const ArithShares& x, const GlobalKeys& gk, std::vector<Reader>& rd,
                                const std::vector<bool>& from);

std::vector<Reader> make_readers(const std::vector<Bytes>& in);

// Opens to every party (one round).
Task<std::vector<uint8_t>> open_to_all(Protocol& P, const GlobalKeys& gk, const BoolShares& x);
Task<std::vector<uint32_t>> open_to_all(Protocol& P, const GlobalKeys& gk, const ArithShares& x);

// Every party contributes 32 fresh random bytes; sid = SHA3-256(tag || all contributions).
Task<Bytes> agree_session_id(Protocol& P, const std::string& tag);

// SIMD GMW: evaluates `c` on `simd` independent instances. secret_inputs[i]
// holds the sharing of secret input wire i (size `simd`), public_inputs[i]
// the public values of public input wire i. Returns one sharing per output.
Task<std::vector<BoolShares>> gmw_eval(Protocol& P, CorrelatedRandomness& cr, std::string label, const Circuit& c,
                                       std::vector<BoolShares> secret_inputs,
                                       std::vector<std::vector<uint8_t>> public_inputs, size_t simd);

// Several independent circuits evaluated side by side: the AND gates of equal
// depth in all of them are opened in one round, so the rounds are those of
// the deepest circuit. Triples are drawn per circuit and level, in job order.
struct GmwJob {
  const Circuit* circ = nullptr;
  std::vector<BoolShares> secret_inputs;
  std::vector<std::vector<uint8_t>> public_inputs;
  size_t simd = 0;
  std::string label;
};
Task<std::vector<std::vector<BoolShares>>> gmw_eval_multi(Protocol& P, CorrelatedRandomness& cr,
                                                          std::vector<GmwJob> jobs);

// Rejection-sampled edaBits uniform in [0, bound] (bound < 2^nbits), as in
// the paper's edaBit_{<=2eta}: candidates are tested in GMW and only the
// validity bits are opened.
Task<void> bounded_edabits(Protocol& P, CorrelatedRandomness& cr, std::string label, uint32_t modulus,
                           uint32_t nbits, uint32_t bound, size_t count, ArithShares& value,
                           std::vector<BoolShares>& bits);

}  // namespace pqc_mpc
