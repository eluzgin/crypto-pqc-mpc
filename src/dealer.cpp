#include "pqc_mpc/dealer.h"

namespace pqc_mpc {

namespace {
enum Kind { kBits = 1, kTriples = 2, kEda = 3 };
}

class DealerEndpoint : public CorrelatedRandomness {
 public:
  DealerEndpoint(std::shared_ptr<TrustedDealer> d, uint32_t party) : d_(std::move(d)), party_(party) {}
  uint32_t parties() const override { return d_->n_; }
  uint32_t party() const override { return party_; }
  const GlobalKeys& global_keys() const override { return d_->keys_[party_]; }

  BoolShares random_bits(const std::string& label, size_t count) override {
    std::lock_guard<std::mutex> g(d_->mu_);
    auto& e = d_->entry(label, kBits, count, 0, 0, party_);
    BoolShares r = std::move(e.a[party_]);
    d_->finish(label, e, party_);
    return r;
  }

  void and_triples(const std::string& label, size_t count, BoolShares& a, BoolShares& b, BoolShares& c) override {
    std::lock_guard<std::mutex> g(d_->mu_);
    auto& e = d_->entry(label, kTriples, count, 0, 0, party_);
    a = std::move(e.a[party_]);
    b = std::move(e.b[party_]);
    c = std::move(e.c[party_]);
    d_->finish(label, e, party_);
  }

  void edabits(const std::string& label, uint32_t modulus, uint32_t nbits, size_t count, ArithShares& value,
               std::vector<BoolShares>& bits) override {
    std::lock_guard<std::mutex> g(d_->mu_);
    auto& e = d_->entry(label, kEda, count, modulus, nbits, party_);
    value = std::move(e.arith[party_]);
    bits = std::move(e.bits[party_]);
    d_->finish(label, e, party_);
  }

 private:
  std::shared_ptr<TrustedDealer> d_;
  uint32_t party_;
};

std::shared_ptr<TrustedDealer> TrustedDealer::create(uint32_t n, const std::vector<uint32_t>& moduli,
                                                     uint32_t rho_bits) {
  return std::shared_ptr<TrustedDealer>(new TrustedDealer(n, moduli, rho_bits));
}

TrustedDealer::TrustedDealer(uint32_t n, const std::vector<uint32_t>& moduli, uint32_t rho_bits) : n_(n) {
  check(n >= 2 && n <= 1024, ErrorCode::BadArg, "dealer: need 2..1024 parties");
  keys_.resize(n);
  for (auto& k : keys_) {
    prg_.fill(k.delta.w, kBlockBytes);
    for (uint32_t m : moduli) {
      std::vector<uint32_t> a(theta_for_modulus(m, rho_bits));
      for (auto& x : a) x = prg_.uniform(m);
      k.alphas.emplace_back(m, std::move(a));
    }
  }
}

std::shared_ptr<TrustedDealer> TrustedDealer::create_with_keys(std::vector<GlobalKeys> keys) {
  auto d = std::shared_ptr<TrustedDealer>(new TrustedDealer(uint32_t(keys.size()), {}, 40));
  d->keys_ = std::move(keys);
  return d;
}

uint32_t TrustedDealer::theta(uint32_t modulus) const { return uint32_t(keys_[0].alpha(modulus).size()); }

std::shared_ptr<CorrelatedRandomness> TrustedDealer::endpoint(uint32_t party) {
  check(party < n_, ErrorCode::BadArg, "dealer: bad party index");
  return std::make_shared<DealerEndpoint>(shared_from_this(), party);
}

size_t TrustedDealer::pending_requests() const {
  std::lock_guard<std::mutex> g(mu_);
  return entries_.size();
}

std::vector<std::vector<uint8_t>> TrustedDealer::share_bits(const std::vector<uint8_t>& values) {
  const size_t C = values.size();
  std::vector<std::vector<uint8_t>> sh(n_, std::vector<uint8_t>(C));
  std::vector<uint8_t> acc(values);
  std::vector<uint64_t> rnd((C + 63) / 64);
  for (uint32_t i = 0; i + 1 < n_; ++i) {
    prg_.fill(rnd.data(), rnd.size() * 8);
    for (size_t c = 0; c < C; ++c) {
      sh[i][c] = (rnd[c / 64] >> (c % 64)) & 1;
      acc[c] ^= sh[i][c];
    }
  }
  sh[n_ - 1] = acc;
  return sh;
}

std::vector<BoolShares> TrustedDealer::make_bits(const std::vector<std::vector<uint8_t>>& shares) {
  const size_t C = shares[0].size();
  std::vector<BoolShares> out;
  out.reserve(n_);
  for (uint32_t i = 0; i < n_; ++i) {
    out.emplace_back(n_, i, C);
    out[i].bit = shares[i];
  }
  for (uint32_t i = 0; i < n_; ++i)
    for (uint32_t j = 0; j < n_; ++j) {
      if (i == j) continue;
      // K_j[x_i] random, M_j[x_i] = K ^ x_i * Delta_j
      Block* k = out[j].key.data() + size_t(i) * C;
      prg_.fill(k, C * kBlockBytes);
      Block* m = out[i].mac.data() + size_t(j) * C;
      const Block& dj = keys_[j].delta;
      for (size_t c = 0; c < C; ++c) m[c] = k[c] ^ masked(shares[i][c], dj);
    }
  return out;
}

std::vector<ArithShares> TrustedDealer::make_arith(uint32_t modulus, const std::vector<uint32_t>& values) {
  const size_t C = values.size();
  const uint32_t theta = this->theta(modulus);
  std::vector<ArithShares> out;
  out.reserve(n_);
  for (uint32_t i = 0; i < n_; ++i) out.emplace_back(n_, i, modulus, theta, C);
  for (size_t c = 0; c < C; ++c) {
    uint32_t acc = values[c] % modulus;
    for (uint32_t i = 0; i + 1 < n_; ++i) {
      uint32_t s = prg_.uniform(modulus);
      out[i].val[c] = s;
      acc = sub_mod(acc, s, modulus);
    }
    out[n_ - 1].val[c] = acc;
  }
  for (uint32_t i = 0; i < n_; ++i)
    for (uint32_t j = 0; j < n_; ++j) {
      if (i == j) continue;
      const auto& aj = keys_[j].alpha(modulus);
      for (uint32_t t = 0; t < theta; ++t) {
        uint32_t* k = out[j].key_row(i, t);
        uint32_t* m = out[i].mac_row(j, t);
        for (size_t c = 0; c < C; ++c) {
          k[c] = prg_.uniform(modulus);
          m[c] = add_mod(k[c], mul_mod(aj[t], out[i].val[c], modulus), modulus);
        }
      }
    }
  return out;
}

TrustedDealer::Entry& TrustedDealer::entry(const std::string& label, int kind, uint64_t p1, uint64_t p2, uint64_t p3,
                                           uint32_t party) {
  auto& used = consumed_[label];
  if (used.empty()) used.assign(n_, 0);
  check(!used[party], ErrorCode::State, "correlated randomness label reused: " + label);
  used[party] = 1;

  auto it = entries_.find(label);
  if (it != entries_.end()) {
    Entry& e = it->second;
    check(e.kind == kind && e.p1 == p1 && e.p2 == p2 && e.p3 == p3, ErrorCode::BadArg,
          "correlated randomness request mismatch for label " + label);
    return e;
  }
  Entry e;
  e.kind = kind;
  e.p1 = p1;
  e.p2 = p2;
  e.p3 = p3;
  e.taken.assign(n_, 0);
  e.remaining = n_;
  const size_t C = size_t(p1);
  if (kind == kBits) {
    std::vector<uint8_t> dummy(C);
    std::vector<std::vector<uint8_t>> sh(n_, std::vector<uint8_t>(C));
    std::vector<uint64_t> rnd((C + 63) / 64);
    for (uint32_t i = 0; i < n_; ++i) {
      prg_.fill(rnd.data(), rnd.size() * 8);
      for (size_t c = 0; c < C; ++c) sh[i][c] = (rnd[c / 64] >> (c % 64)) & 1;
    }
    e.a = make_bits(sh);
  } else if (kind == kTriples) {
    std::vector<uint8_t> va(C), vb(C), vc(C);
    std::vector<uint64_t> rnd((C + 63) / 64 * 2);
    prg_.fill(rnd.data(), rnd.size() * 8);
    const size_t half = rnd.size() / 2;
    for (size_t c = 0; c < C; ++c) {
      va[c] = (rnd[c / 64] >> (c % 64)) & 1;
      vb[c] = (rnd[half + c / 64] >> (c % 64)) & 1;
      vc[c] = va[c] & vb[c];
    }
    e.a = make_bits(share_bits(va));
    e.b = make_bits(share_bits(vb));
    e.c = make_bits(share_bits(vc));
  } else {
    const uint32_t modulus = uint32_t(p2), nbits = uint32_t(p3);
    check(nbits >= 1 && nbits <= 31, ErrorCode::BadArg, "edabit width");
    const uint64_t range = std::min<uint64_t>(modulus, uint64_t(1) << nbits);
    std::vector<uint32_t> R(C);
    for (auto& r : R) r = prg_.uniform(uint32_t(range));
    e.arith = make_arith(modulus, R);
    e.bits.assign(n_, {});
    for (uint32_t k = 0; k < nbits; ++k) {
      std::vector<uint8_t> v(C);
      for (size_t c = 0; c < C; ++c) v[c] = (R[c] >> k) & 1;
      auto bs = make_bits(share_bits(v));
      for (uint32_t i = 0; i < n_; ++i) e.bits[i].push_back(std::move(bs[i]));
    }
  }
  return entries_.emplace(label, std::move(e)).first->second;
}

void TrustedDealer::finish(const std::string& label, Entry& e, uint32_t party) {
  e.taken[party] = 1;
  if (--e.remaining == 0) entries_.erase(label);
}

}  // namespace pqc_mpc
