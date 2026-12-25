// Silent correlated-OT extension in the style of Ferret (Yang, Weng, Lan,
// Zhang, Wang; CCS 2020), with malicious security.
//
// One LPN instance turns cost() correlated OTs into n() new ones:
//   * every tree of 2^log_bin leaves is a GGM tree the sender expands from a
//     seed; the receiver learns all leaves but one (position alpha, its noise
//     position) through log_bin OTs built from existing correlated OTs, and a
//     correction makes the two leaf vectors differ by Delta exactly at alpha;
//   * one random linear check over GF(2^lambda) per batch, masked by lambda
//     further correlated OTs, catches a sender whose trees are inconsistent
//     (it can still guess noise positions, and is caught if it guesses wrong:
//     the leakage Ferret's analysis allows for);
//   * both sides apply the same public d-local linear code to k old correlated
//     OTs and add the sparse vectors: the result is n pseudorandom correlated
//     OTs under LPN with regular noise.
// The first cost() OTs of a run come from the IKNP extension; later instances
// are paid for by earlier output, so the traffic per OT is about 1 bit (the
// derandomization that turns a random choice bit into the wanted one).
//
// Rounds: 4 per batch of instances, 1 per request served from the pool.
#pragma once

#include "pqc_mpc/ot.h"

namespace pqc_mpc::ot {

// Random correlated OTs with every peer, in both directions, for one run.
// Entry i toward peer j: K[i] (I am sender), M[i] and x[i] (I am receiver).
class CotPool {
 public:
  CotPool(uint32_t n, uint32_t me);
  struct Peer {
    std::vector<Block> K, M;
    std::vector<uint8_t> x;
  };
  std::vector<Peer> peer;
  size_t pos = 0;         // entries before pos are used up (same for all peers)
  size_t total = 0;       // entries held per peer
  uint64_t instances = 0; // LPN instances run so far (tweak counter)
  uint64_t served = 0;    // OTs handed out
  Bytes key;              // per-run public key for hashes and the code
  size_t available() const { return total - pos; }
};

// Creates S.pool for the lifetime of the scope unless one exists already.
// Every party must open and close scopes at the same points of the protocol.
class PoolScope {
 public:
  explicit PoolScope(OtSetup& S);
  ~PoolScope();
  PoolScope(const PoolScope&) = delete;
  PoolScope& operator=(const PoolScope&) = delete;

 private:
  OtSetup& s_;
  bool own_;
};

namespace testing {
// Fault injection for tests: party `party` corrupts one tree correction.
struct SilentFaults {
  int party = -1;
  bool corrupt_tree = false;
};
SilentFaults& silent_faults();
}  // namespace testing

}  // namespace pqc_mpc::ot
