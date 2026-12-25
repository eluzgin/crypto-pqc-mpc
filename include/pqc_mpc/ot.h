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

// ------------------------------------------------------- silent OT parameters
// LPN parameters for the silent (Ferret-style) correlated-OT extension: one
// instance turns cost() correlated OTs into n() new ones, using a d-local
// linear code of dimension k and regular noise with one error in each of
// trees() blocks of 2^log_bin positions.
//
// The defaults are deliberately larger than the sets published with Ferret
// (CCS 2020): Kim et al., "Regular Syndrome Decoding Is Easier Than Previously
// Estimated" (arXiv 2610.29175, Oct 2026) puts those at about 2^98 and 2^110
// operations. Their attack costs about 2^(t * (k/n) / ln 2), which is 2^369
// here (t = 2048, k/n = 1/8) against 2^104 for Ferret's main set. This margin
// is a heuristic reading of that paper, not the output of an estimator.
struct LpnParams {
  uint32_t log_n = 24, log_bin = 13, k = uint32_t(1) << 21, d = 10;
  size_t n() const { return size_t(1) << log_n; }
  size_t trees() const { return size_t(1) << (log_n - log_bin); }
  size_t cost() const { return size_t(k) + trees() * log_bin + kLambdaBits; }
  void validate() const;  // throws ErrorCode::BadArg
  static LpnParams standard() { return {}; }
  // Tiny instance for tests. Offers no security.
  static LpnParams toy_insecure() { return {15, 6, 4096, 10}; }
};

// How correlated OTs are produced during preprocessing.
//  Iknp:   the IKNP extension: lambda bits of traffic per OT; security rests
//          on the base OTs (ML-KEM) and on hashing only. The default.
//  Silent: the silent extension: about 1 bit per OT, but it adds the LPN
//          assumption with regular noise. LPN is believed to resist quantum
//          attacks, yet it is not a standardized assumption and its concrete
//          parameters are still moving (see LpnParams), so this is opt-in.
// All parties must use the same mode and parameters.
enum class CotMode : uint8_t { Iknp, Silent };

class CotPool;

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

  // Run-time configuration and state; none of it is serialized.
  CotMode cot_mode = CotMode::Iknp;
  LpnParams lpn;
  std::shared_ptr<CotPool> pool;   // random correlated OTs of the current run
  uint64_t silent_instances = 0;   // LPN instances run on this object (statistics)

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

// As cot_extend_all, but with fresh random choice bits that are independent
// for every peer: bits[j][i] is my choice bit toward peer j, out.M(j, i) and
// out.K(j, i) as above (out.bit is unused). Seeds the silent extension.
Task<void> cot_extend_random(Protocol& P, OtSetup& S, size_t count, BoolShares& out,
                             std::vector<std::vector<uint8_t>>& bits);

// Correlated OTs with the same choice bits toward every peer, from whichever
// extension S.cot_mode selects: the silent one needs S.pool (see silent_ot.h),
// otherwise this is cot_extend_all.
Task<void> cot_all(Protocol& P, OtSetup& S, const std::vector<uint8_t>& choice, BoolShares& out);

// Authenticated inputs mod m (MASCOT-style COPE, 1 round): every party inputs
// a vector of the same length; returns the BDOZ sharing of the sum over parties
// of the inputs, with MACs under every party's alpha keys. A party that
// deviates can at most guess bits of a peer's alpha, at the cost of being
// caught (ErrorCode::Abort) at the next MAC-checked opening.
Task<ArithShares> auth_inputs(Protocol& P, OtSetup& S, uint32_t modulus, const std::vector<uint32_t>& mine);

// Bits needed for values in [0, m).
uint32_t bit_length(uint64_t v);

}  // namespace pqc_mpc::ot
