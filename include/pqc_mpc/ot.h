// Oblivious transfer for the dealer-free preprocessing.
//
//  * Base OTs from ML-KEM (FIPS 203) in the Masny-Rindal "endemic OT" style:
//    the receiver sends two vectors r_0, r_1 in the ML-KEM public-key space
//    such that r_b + H(r_{1-b}) is a real ML-KEM key it holds the secret for;
//    the sender re-derives both keys and encapsulates to each. Post-quantum
//    under MLWE, in the random-oracle model.
//  * Correlated OT extension in the IKNP style with the KOS15 consistency
//    check (malicious receiver), using only SHAKE and GF(2^lambda)
//    arithmetic: post-quantum under symmetric assumptions.
//
// The base OTs run once per pair of parties (OtSetup, persisted); afterwards
// any number of correlated OTs can be extended. The correlation is exactly the
// TinyOT MAC relation: for receiver i with choice bit x and sender j,
//   t = q ^ x * Delta_j,
// where Delta_j is j's global key (its base-OT choice string).
#pragma once

#include <array>
#include <memory>

#include "pqc_mpc/mlkem.h"
#include "pqc_mpc/protocol.h"
#include "pqc_mpc/shares.h"

namespace pqc_mpc::ot {

// ------------------------------------------------------- GF(2^lambda)
// Polynomial basis; lambda = 128: x^128 + x^7 + x^2 + x + 1,
// lambda = 256: x^256 + x^10 + x^5 + x^2 + 1.
struct Wide {
  uint64_t w[2 * kBlockWords] = {};
};
void gf_mul_acc(Wide& acc, const Block& a, const Block& b);  // acc += a*b (unreduced)
Block gf_reduce(const Wide& acc);
Block gf_mul(const Block& a, const Block& b);

// ------------------------------------------------------- hashing
// Correlation-robust hash H(key, tweak, x) -> (lambda-bit block, extra bit),
// SHAKE128 over a single input block. Tweaks must never repeat under one key.
class CrHash {
 public:
  CrHash(const Bytes& sid, uint32_t domain);
  void operator()(uint64_t tweak, const Block& x, Block& out, uint8_t& bit) const;

 private:
  uint64_t key_[4];
  uint32_t domain_;
};

// 64x64 bit-matrix transpose in place: bit j of a[i] <-> bit i of a[j].
void transpose64(uint64_t a[64]);

// ------------------------------------------------------- setup
mlkem::Level base_ot_kem();  // ML-KEM-768 for lambda = 128, ML-KEM-1024 for 256

// A party's persistent OT state: its global keys and, per peer, the seeds
// left by the base OTs in both directions.
class OtSetup {
 public:
  uint32_t n = 0, me = 0;
  GlobalKeys gk;  // delta = my base-OT choice string; alphas sampled locally
  Bytes sid;      // setup session id
  using Seed = std::array<uint8_t, 32>;
  // [peer][column]
  std::vector<std::vector<Seed>> send_seed;  // I am COT sender to peer: seed for choice delta_c
  std::vector<std::vector<Seed>> recv_seed0, recv_seed1;  // I am COT receiver from peer
  std::vector<uint64_t> extensions;  // extension calls started with each peer

  // Set as soon as any run on this setup fails (a check caught a deviating
  // peer, or a message was malformed). The consistency checks leak a little
  // about delta/alpha each time a cheater trips them, which is acceptable once
  // but adds up over retries, so a retired setup refuses all further use
  // (ErrorCode::State). Run SetupProtocol again; key shares made under the
  // retired setup's MAC keys should be replaced as well.
  bool retired = false;
  void require_usable() const;

  // Arithmetic MACs (COPE): per modulus m, theta * kbits base OTs per peer in
  // which the key holder's choice bits are the bits of its alpha_t keys.
  struct ArithOt {
    uint32_t modulus = 0, theta = 0, kbits = 0;
    std::vector<std::vector<Seed>> chooser;       // [peer][t*kbits + c]: I hold peer's MAC keys
    std::vector<std::vector<Seed>> prov0, prov1;  // [peer][col]: I authenticate my inputs to peer
  };
  std::vector<ArithOt> arith;
  std::vector<uint64_t> arith_calls;  // COPE calls started with each peer
  const ArithOt& arith_for(uint32_t modulus) const;

  Bytes serialize() const;
  static std::shared_ptr<OtSetup> deserialize(const Bytes& b);
};

// Runs the base OTs with every peer (3 rounds). `moduli` lists the prime fields
// whose arithmetic MAC keys alpha are sampled; their base OTs are run too.
Task<std::shared_ptr<OtSetup>> base_ot_setup(Protocol& P, const std::vector<uint32_t>& moduli);

// Extends correlated OTs with every peer at once, using the same choice bits
// toward everyone (3 rounds). Fills `out` as authenticated shares of my bits:
// out.bit = choice, out.M(j, i) = t_i (receiver from j), out.K(j, i) = q_i
// (sender to j). Throws ErrorCode::Abort if a peer fails the KOS check.
// The per-peer stream counters are advanced before anything is sent, so a
// run that fails or is abandoned never reuses a PRG stream; any failure
// retires the setup.
// Consistency of the choice bits across peers is NOT checked here (see
// preprocess.h, which does).
Task<void> cot_extend_all(Protocol& P, OtSetup& S, const std::vector<uint8_t>& choice, BoolShares& out);

// Authenticated inputs mod m (MASCOT-style COPE, 1 round): every party inputs
// a vector of the same length; returns the BDOZ sharing of the sum over parties
// of the inputs, with MACs under every party's alpha keys. A party that
// deviates can at most guess bits of a peer's alpha, at the cost of being
// caught (ErrorCode::Abort) at the next MAC-checked opening.
Task<ArithShares> auth_inputs(Protocol& P, OtSetup& S, uint32_t modulus, const std::vector<uint32_t>& mine);

// Bits needed for values in [0, m).
uint32_t bit_length(uint64_t v);

}  // namespace pqc_mpc::ot
