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
// edaBits (random r shared mod m and as bits) are produced as follows:
//
//  4. Conversion: a random XOR-shared r is moved to Z_m by opening
//     v = r + sum_j s_j, where s_j is party j's private mask (40 bits wider
//     than r, so v statistically hides r), authenticated as Boolean bits
//     (aBits) and as an element of Z_m (COPE, ot::auth_inputs). Then
//     <r>_m = v - sum_j <s_j>_m. A party whose two mask encodings disagree can
//     only add an error of its own choosing, independent of honest data.
//  5. Verified checkers: full-range edaBits (r < m by rejection) are bucketed;
//     each bucket's first element is checked against the others by opening
//     (g_1 + g_k) mod m in both domains (g_k is sacrificed).
//  6. Every other edaBit (any range, e.g. small bounded ones) is checked against
//     one fresh verified checker in the same way.
//
// The output is a PreprocessedRandomness store implementing the
// CorrelatedRandomness interface.
#pragma once

#include <deque>

#include "pqc_mpc/dealer.h"
#include "pqc_mpc/ot.h"
#include "pqc_mpc/protocol.h"

namespace pqc_mpc::pre {

constexpr uint32_t kRhoBits = 40;  // statistical security parameter

// Width of the per-triple check value in the leaky AND. The check compares
// shares of (x*y ^ z) * Delta; only kLeakyCheckBits bits of Delta take part,
// so a wrong triple passes only if the cheater guesses that many bits of the
// honest parties' Delta in one try (a wrong guess aborts and retires the
// setup). This is a statistical bound like the bucketing; it shortens no key.
constexpr uint32_t kLeakyCheckBits = kRhoBits;
constexpr size_t kLeakyCheckBytes = (kLeakyCheckBits + 7) / 8;
static_assert(kLeakyCheckBits >= 40 && kLeakyCheckBits <= 64, "leaky AND check width must be 40..64 bits");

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

// One kind of edaBit: `count` values uniform in [0, min(modulus, 2^nbits)).
struct EdaSpec {
  uint32_t modulus = 0, nbits = 0;
  size_t count = 0;
};

// What a PreprocessProtocol run should produce.
// Triples per bucketing chunk. Each chunk costs a fixed number of rounds
// (9 with silent OT), so larger chunks mean fewer rounds over a network, at
// the price of memory: a chunk of L triples holds about 4 * B * L shares
// (B = bucket_size(L)) of 1 + 32 * n bytes each while it is made.
constexpr size_t kDefaultChunk = size_t(1) << 20;

struct Request {
  size_t bits = 0, triples = 0;
  std::vector<EdaSpec> edabits;
  size_t chunk = kDefaultChunk;  // triples per bucketing chunk (also caps edaBit chunks)
};

// Produces edaBits of the requested kinds into `out`, generating the triples
// and bits it needs internally.
Task<void> make_edabits(Protocol& P, ot::OtSetup& S, const Bytes& sid, const std::vector<EdaSpec>& specs,
                        class PreprocessedRandomness& out, size_t chunk = kDefaultChunk);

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

  // Material is kept in the chunks it was added in; a chunk is freed as soon
  // as it is used up, so a store holds only what is still unused.
  void add_bits(BoolShares b);
  void add_triples(BoolShares a, BoolShares b, BoolShares c);
  void add_edabits(uint32_t modulus, uint32_t nbits, const ArithShares& v, const std::vector<BoolShares>& bits);
  size_t bits_available() const { return bits_avail_; }
  size_t triples_available() const { return tri_avail_; }
  size_t edabits_available(uint32_t modulus, uint32_t nbits) const;

  Bytes serialize() const;  // remaining material only
  static std::shared_ptr<PreprocessedRandomness> deserialize(const Bytes& b);

 private:
  uint32_t n_, me_;
  GlobalKeys gk_;
  struct Chunk {
    std::vector<BoolShares> v;  // one vector (bits) or three (triples), same size
    size_t off = 0;
  };
  std::deque<Chunk> bits_, tri_;
  size_t bits_avail_ = 0, tri_avail_ = 0;
  static void push(std::deque<Chunk>& q, size_t& avail, std::vector<BoolShares> v);
  static std::vector<BoolShares> take(std::deque<Chunk>& q, size_t& avail, size_t count, size_t width, uint32_t n,
                                      uint32_t me);
  struct EdaPool {
    uint32_t modulus, nbits;
    ArithShares value;
    std::vector<BoolShares> bits;
    size_t off = 0;
  };
  std::vector<EdaPool> eda_;
  EdaPool* pool(uint32_t modulus, uint32_t nbits);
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

// Records what a protocol run consumes (wrap any provider, e.g. a dealer in a
// dry run), to size a Request.
class UsageRecorder : public CorrelatedRandomness {
 public:
  explicit UsageRecorder(std::shared_ptr<CorrelatedRandomness> inner) : in_(std::move(inner)) {}
  uint32_t parties() const override { return in_->parties(); }
  uint32_t party() const override { return in_->party(); }
  const GlobalKeys& global_keys() const override { return in_->global_keys(); }
  BoolShares random_bits(const std::string& label, size_t count) override;
  void and_triples(const std::string& label, size_t count, BoolShares& a, BoolShares& b, BoolShares& c) override;
  void edabits(const std::string& label, uint32_t modulus, uint32_t nbits, size_t count, ArithShares& value,
               std::vector<BoolShares>& bits) override;
  // The consumption so far, scaled by `margin` (plus a small constant slack).
  Request request(double margin = 1.25) const;
  void reset() { used_ = Request(); }

 private:
  std::shared_ptr<CorrelatedRandomness> in_;
  Request used_;
};

// Produces the material of a Request: authenticated random bits, AND triples
// (in chunks; larger chunks need smaller buckets) and edaBits. The setup's
// OT counters advance, so persist the setup again afterwards: never run two
// preprocessings from the same saved setup.
class PreprocessProtocol : public Protocol {
 public:
  PreprocessProtocol(std::shared_ptr<ot::OtSetup> setup, Request request);
  PreprocessProtocol(std::shared_ptr<ot::OtSetup> setup, size_t bits, size_t triples, size_t chunk = kDefaultChunk);
  std::shared_ptr<PreprocessedRandomness> result() const;

 protected:
  Task<void> body() override;

 private:
  std::shared_ptr<ot::OtSetup> setup_;
  Request req_;
  std::shared_ptr<PreprocessedRandomness> out_;
};

// Fault injection for tests of the cheating-detection paths. Off by default;
// production code never sets it.
namespace testing {
struct Faults {
  int party = -1;               // which party misbehaves (-1: nobody)
  bool flip_half_and = false;   // flip every half-AND bit sent to the next peer
  int bad_mask_nbits = -1;      // edaBit conversions of this width: arithmetic mask off by one
  bool corrupt_check = false;   // leaky AND: flip one bit of every check value sent to the next peer
};
Faults& faults();
}  // namespace testing

}  // namespace pqc_mpc::pre
