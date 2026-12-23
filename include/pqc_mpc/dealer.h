// Correlated randomness (the F_Corr / F_Pre functionality of the paper).
//
// Protocols draw authenticated random bits, AND triples and edaBits from a
// `CorrelatedRandomness` handle. Every request carries a label; all parties
// must request the same labels with the same parameters, and each label can
// be consumed once per party.
//
// `TrustedDealer` is the reference provider: one process that knows every
// party's global keys and hands out the material. It is the same trust model
// as the paper's evaluation ("a dealer samples the ML-DSA keys and the
// edaBits"). A dealer-free provider (TinyOT over OT extension with
// post-quantum base OTs) can be plugged in behind the same interface.
#pragma once

#include <map>
#include <memory>
#include <mutex>

#include "pqc_mpc/random.h"
#include "pqc_mpc/shares.h"

namespace pqc_mpc {

class CorrelatedRandomness {
 public:
  virtual ~CorrelatedRandomness() = default;
  virtual uint32_t parties() const = 0;
  virtual uint32_t party() const = 0;
  virtual const GlobalKeys& global_keys() const = 0;

  // `count` authenticated uniformly random bits.
  virtual BoolShares random_bits(const std::string& label, size_t count) = 0;
  // `count` authenticated triples with c = a AND b.
  virtual void and_triples(const std::string& label, size_t count, BoolShares& a, BoolShares& b, BoolShares& c) = 0;
  // `count` edaBits: R uniform in [0, min(modulus, 2^nbits)), shared both as
  // an authenticated element of Z_modulus and as nbits authenticated bits
  // (bits[k] holds bit k of every R).
  virtual void edabits(const std::string& label, uint32_t modulus, uint32_t nbits, size_t count, ArithShares& value,
                       std::vector<BoolShares>& bits) = 0;
};

class TrustedDealer : public std::enable_shared_from_this<TrustedDealer> {
 public:
  // `moduli` lists the prime fields arithmetic MACs are needed for.
  static std::shared_ptr<TrustedDealer> create(uint32_t n, const std::vector<uint32_t>& moduli,
                                               uint32_t rho_bits = 40);
  // A dealer that uses keys the parties chose themselves (one GlobalKeys per
  // party, e.g. from dealer-free preprocessing). It still learns those keys:
  // this exists only to supply material that has no dealer-free protocol yet
  // (edaBits) in hybrid deployments and tests.
  static std::shared_ptr<TrustedDealer> create_with_keys(std::vector<GlobalKeys> keys);
  std::shared_ptr<CorrelatedRandomness> endpoint(uint32_t party);
  uint32_t parties() const { return n_; }
  uint32_t theta(uint32_t modulus) const;

  // Requests that some party has made and others have not collected yet.
  size_t pending_requests() const;

 private:
  friend class DealerEndpoint;
  TrustedDealer(uint32_t n, const std::vector<uint32_t>& moduli, uint32_t rho_bits);

  struct Entry {
    int kind;
    uint64_t p1, p2, p3;
    std::vector<BoolShares> a, b, c;            // per party
    std::vector<ArithShares> arith;             // per party
    std::vector<std::vector<BoolShares>> bits;  // per party
    std::vector<uint8_t> taken;
    uint32_t remaining;
  };

  Entry& entry(const std::string& label, int kind, uint64_t p1, uint64_t p2, uint64_t p3, uint32_t party);
  void finish(const std::string& label, Entry& e, uint32_t party);
  std::vector<BoolShares> make_bits(const std::vector<std::vector<uint8_t>>& shares);
  std::vector<std::vector<uint8_t>> share_bits(const std::vector<uint8_t>& values);
  std::vector<ArithShares> make_arith(uint32_t modulus, const std::vector<uint32_t>& values);

  uint32_t n_;
  std::vector<GlobalKeys> keys_;
  Prg prg_;
  mutable std::mutex mu_;
  std::map<std::string, Entry> entries_;
  std::map<std::string, std::vector<uint8_t>> consumed_;  // label -> which parties consumed it
};

}  // namespace pqc_mpc
