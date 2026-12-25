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

#include <deque>

#include "pqc_mpc/ot.h"

namespace pqc_mpc::ot {

// Random correlated OTs with every peer, in both directions, for one run.
// Entry i toward peer j: K[i] (I am sender), M[i] and x[i] (I am receiver).
// Entries are held in segments (one per LPN instance, or the bootstrap batch)
// and handed out in order; a segment is freed once it is used up.
class CotPool {
 public:
  CotPool(uint32_t n, uint32_t me);
  struct Segment {
    std::vector<Block> K, M;
    std::vector<uint8_t> x;
  };
  std::vector<std::deque<Segment>> peer;  // per peer; empty for me
  std::deque<size_t> seg_len;             // entries per segment (same for all peers)
  size_t pos = 0;                         // used entries of the front segment
  size_t avail = 0;                       // unused entries per peer
  uint64_t instances = 0;                 // LPN instances run so far (tweak counter)
  uint64_t served = 0;                    // OTs handed out
  Bytes key;                              // per-run public key for hashes and the code
  size_t available() const { return avail; }

  // Chained coin tossing for the preprocessing checks (preprocess.cpp): each
  // party reveals its share of coin k together with a commitment to its share
  // of coin k+1, so every coin after the first costs one round.
  bool coin_primed = false;
  uint64_t coin_index = 0;
  uint8_t coin_mine[32] = {};
  uint8_t coin_next[32] = {};
  std::vector<Bytes> coin_commit;  // per peer: commitment to its share of coin coin_index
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
