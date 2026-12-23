// Dealer-free preprocessing: authenticated bits and AND triples (TinyOT).
//
// Replaces the Boolean half of the TrustedDealer with an n-party protocol
// secure against n-1 malicious parties, built on ot.h (ML-KEM base OTs, KOS
// correlated OT extension). Following Wang-Ranellucci-Katz (CCS'17,
// "Global-scale secure multiparty computation"):
//
//  1. aBits: each party's bits are authenticated toward every peer by
//     correlated OT; a coin-tossed linear check (plus an echo of the opened
//     values) ensures a party used the same bits with every peer.
//  2. Leaky AND triples: half-AND via correlation-robust hashing of MAC keys,
//     then a check that sum_i H_i = (xy ^ z) * Delta = 0, compressed with a
//     coin-tossed GF(2^lambda) combination and committed before opening. A
//     cheater can learn a bit of x with probability 1/2 of being caught.
//  3. Bucketing: triples are randomly permuted into buckets of B and combined,
//     so a triple is leaky only if all B in its bucket are; B = ceil(1 + rho /
//     log2 L) for L triples per chunk.
//
// The output is a PreprocessedRandomness store implementing the
// CorrelatedRandomness interface. edaBits (the arithmetic half) are not yet
// produced dealer-free: requests for them go to an optional fallback provider.
#pragma once

#include "pqc_mpc/dealer.h"
#include "pqc_mpc/ot.h"
#include "pqc_mpc/protocol.h"

namespace pqc_mpc::pre {

constexpr uint32_t kRhoBits = 40;  // statistical security parameter

// Bucket size for L triples at rho bits of statistical security.
uint32_t bucket_size(size_t L, uint32_t rho = kRhoBits);

// Commit-then-reveal coin toss (2 rounds); returns 32 shared random bytes.
Task<Bytes> coin_toss(Protocol& P, const Bytes& sid, const std::string& tag);

// Checked authenticated random bits (aBits), `count` of them.
Task<BoolShares> abits(Protocol& P, ot::OtSetup& S, const Bytes& sid, size_t count);

// Leaky AND triples (z = x AND y); x may leak one bit per cheating attempt.
Task<void> leaky_triples(Protocol& P, ot::OtSetup& S, const Bytes& sid, size_t count, BoolShares& x,
                         BoolShares& y, BoolShares& z);

// Fully secure AND triples via bucketing.
Task<void> and_triples(Protocol& P, ot::OtSetup& S, const Bytes& sid, size_t count, BoolShares& a, BoolShares& b,
                       BoolShares& c);

// A pool of preprocessed material, consumed in request order (all parties
// make the same requests in the same order, as the protocols guarantee).
class PreprocessedRandomness : public CorrelatedRandomness {
 public:
  PreprocessedRandomness(uint32_t n, uint32_t me, GlobalKeys gk);

  uint32_t parties() const override { return n_; }
  uint32_t party() const override { return me_; }
  const GlobalKeys& global_keys() const override { return gk_; }
  BoolShares random_bits(const std::string& label, size_t count) override;
  void and_triples(const std::string& label, size_t count, BoolShares& a, BoolShares& b, BoolShares& c) override;
  void edabits(const std::string& label, uint32_t modulus, uint32_t nbits, size_t count, ArithShares& value,
               std::vector<BoolShares>& bits) override;

  // Provider for requests this store cannot serve yet (edaBits). It must use
  // the same global keys (see TrustedDealer::create_with_keys).
  void set_fallback(std::shared_ptr<CorrelatedRandomness> f) { fallback_ = std::move(f); }

  void add_bits(const BoolShares& b);
  void add_triples(const BoolShares& a, const BoolShares& b, const BoolShares& c);
  size_t bits_available() const { return bits_.size - bits_off_; }
  size_t triples_available() const { return ta_.size - tri_off_; }

  Bytes serialize() const;  // remaining material only
  static std::shared_ptr<PreprocessedRandomness> deserialize(const Bytes& b);

 private:
  uint32_t n_, me_;
  GlobalKeys gk_;
  BoolShares bits_, ta_, tb_, tc_;
  size_t bits_off_ = 0, tri_off_ = 0;
  std::shared_ptr<CorrelatedRandomness> fallback_;
};

// One-time setup: base OTs with every peer. Persist setup()->serialize().
class SetupProtocol : public Protocol {
 public:
  SetupProtocol(uint32_t n, uint32_t me, std::vector<uint32_t> moduli);
  std::shared_ptr<ot::OtSetup> setup() const;

 protected:
  Task<void> body() override;

 private:
  std::vector<uint32_t> moduli_;
  std::shared_ptr<ot::OtSetup> setup_;
};

// Produces `bits` authenticated random bits and `triples` AND triples, in
// chunks of at most `chunk` triples (bounds memory; larger chunks need
// smaller buckets). The setup's extension counters advance, so persist the
// setup again afterwards.
class PreprocessProtocol : public Protocol {
 public:
  PreprocessProtocol(std::shared_ptr<ot::OtSetup> setup, size_t bits, size_t triples, size_t chunk = size_t(1) << 16);
  std::shared_ptr<PreprocessedRandomness> result() const;

 protected:
  Task<void> body() override;

 private:
  std::shared_ptr<ot::OtSetup> setup_;
  size_t bits_, triples_, chunk_;
  std::shared_ptr<PreprocessedRandomness> out_;
};

// Fault injection for tests of the cheating-detection paths. Off by default;
// production code never sets it.
namespace testing {
struct Faults {
  int party = -1;               // which party misbehaves (-1: nobody)
  bool flip_half_and = false;   // flip every half-AND bit sent to the next peer
};
Faults& faults();
}  // namespace testing

}  // namespace pqc_mpc::pre
