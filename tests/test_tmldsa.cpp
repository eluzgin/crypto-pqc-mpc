// End-to-end threshold ML-DSA: DKG, presign, online signing, FIPS 204 verification.
#include <chrono>

#include "test.h"

using namespace pqc_mpc;
using namespace pqc_mpc::tmldsa;

namespace {

std::vector<std::shared_ptr<KeyShare>> keygen_all(Level L, uint32_t n, std::shared_ptr<TrustedDealer>& dealer) {
  dealer = make_dealer(L, n);
  std::vector<std::unique_ptr<KeyGenProtocol>> kg;
  std::vector<Protocol*> ps;
  for (uint32_t i = 0; i < n; ++i) {
    kg.push_back(std::make_unique<KeyGenProtocol>(L, dealer->endpoint(i)));
    ps.push_back(kg.back().get());
  }
  run_local(ps);
  std::vector<std::shared_ptr<KeyShare>> keys;
  for (auto& k : kg) keys.push_back(k->key_share());
  return keys;
}

Bytes sign_all(const std::vector<std::shared_ptr<KeyShare>>& keys, std::shared_ptr<TrustedDealer> dealer,
               const Bytes& msg, const Bytes& ctx, uint32_t* attempts) {
  std::vector<std::unique_ptr<SignProtocol>> sp;
  std::vector<Protocol*> ps;
  for (uint32_t i = 0; i < keys.size(); ++i) {
    sp.push_back(std::make_unique<SignProtocol>(keys[i], dealer->endpoint(i), msg, ctx));
    ps.push_back(sp.back().get());
  }
  uint64_t bytes = run_local(ps);
  for (auto& s : sp) REQUIRE(s->signature() == sp[0]->signature());
  if (attempts) *attempts = sp[0]->attempts();
  std::printf("    %u attempt(s), %.1f MB exchanged\n", sp[0]->attempts(), double(bytes) / 1e6);
  return sp[0]->signature();
}

void end_to_end(Level L, uint32_t n) {
  auto t0 = std::chrono::steady_clock::now();
  std::shared_ptr<TrustedDealer> dealer;
  auto keys = keygen_all(L, n, dealer);
  for (auto& k : keys) REQUIRE(k->pk == keys[0]->pk);
  REQUIRE(keys[0]->pk.size() == mldsa::params(L).pk_bytes());
  auto t1 = std::chrono::steady_clock::now();
  std::printf("    %s n=%u: keygen %.2fs\n", mldsa::params(L).name, n, std::chrono::duration<double>(t1 - t0).count());
  Bytes msg = {'t', 'h', 'r', 'e', 's', 'h', 'o', 'l', 'd'};
  Bytes ctx = {'c', 't', 'x'};
  Bytes sig = sign_all(keys, dealer, msg, ctx, nullptr);
  auto t2 = std::chrono::steady_clock::now();
  std::printf("    sign %.2fs\n", std::chrono::duration<double>(t2 - t1).count());
  REQUIRE(sig.size() == mldsa::params(L).sig_bytes());
  REQUIRE(mldsa::verify(L, keys[0]->pk, msg.data(), msg.size(), sig, ctx));
  Bytes other = msg;
  other[0] ^= 1;
  REQUIRE(!mldsa::verify(L, keys[0]->pk, other.data(), other.size(), sig, ctx));
  REQUIRE(dealer->pending_requests() == 0);
}

}  // namespace

SLOW_TEST_CASE(threshold_mldsa44_2_parties) { end_to_end(Level::ML_DSA_44, 2); }
SLOW_TEST_CASE(threshold_mldsa44_3_parties) { end_to_end(Level::ML_DSA_44, 3); }
SLOW_TEST_CASE(threshold_mldsa65_2_parties) { end_to_end(Level::ML_DSA_65, 2); }
SLOW_TEST_CASE(threshold_mldsa87_2_parties) { end_to_end(Level::ML_DSA_87, 2); }

SLOW_TEST_CASE(threshold_key_share_serialization_and_split_phases) {
  const Level L = Level::ML_DSA_44;
  const uint32_t n = 2;
  std::shared_ptr<TrustedDealer> dealer;
  auto keys = keygen_all(L, n, dealer);
  // Round-trip the key shares through bytes.
  std::vector<std::shared_ptr<KeyShare>> loaded;
  for (auto& k : keys) {
    auto k2 = KeyShare::deserialize(k->serialize());
    REQUIRE(k2->pk == k->pk && k2->s_q.val == k->s_q.val && k2->lsb_e.bit == k->lsb_e.bit);
    loaded.push_back(k2);
  }
  // Corrupted share bytes are rejected.
  Bytes bad = keys[0]->serialize();
  bad.resize(bad.size() - 3);
  REQUIRE_THROWS_CODE(KeyShare::deserialize(bad), ErrorCode::Format);

  // Run presign and online as separate protocols until an attempt succeeds.
  Bytes msg = {'s', 'p', 'l', 'i', 't'};
  Bytes sig;
  int attempts = 0;
  while (sig.empty()) {
    REQUIRE(++attempts < 64);
    std::vector<std::unique_ptr<PresignProtocol>> pre;
    std::vector<Protocol*> ps;
    for (uint32_t i = 0; i < n; ++i) {
      pre.push_back(std::make_unique<PresignProtocol>(loaded[i], dealer->endpoint(i)));
      ps.push_back(pre.back().get());
    }
    run_local(ps);
    std::vector<std::unique_ptr<SignOnlineProtocol>> on;
    ps.clear();
    for (uint32_t i = 0; i < n; ++i) {
      on.push_back(std::make_unique<SignOnlineProtocol>(loaded[i], pre[i]->take_presignature(), msg));
      ps.push_back(on.back().get());
    }
    uint64_t online_bytes = run_local(ps);
    for (auto& o : on) REQUIRE(o->outcome() == on[0]->outcome());
    REQUIRE(ps[0]->rounds() == 4);
    if (on[0]->outcome() == AttemptOutcome::Signed) {
      sig = on[0]->signature();
      std::printf("    online phase: 4 rounds, %.2f MB\n", double(online_bytes) / 1e6);
    }
  }
  REQUIRE(mldsa::verify(L, keys[0]->pk, msg.data(), msg.size(), sig));
}

SLOW_TEST_CASE(threshold_rejects_message_mismatch_and_tampering) {
  const Level L = Level::ML_DSA_44;
  const uint32_t n = 2;
  std::shared_ptr<TrustedDealer> dealer;
  auto keys = keygen_all(L, n, dealer);
  auto presign = [&]() {
    std::vector<std::unique_ptr<PresignProtocol>> pre;
    std::vector<Protocol*> ps;
    for (uint32_t i = 0; i < n; ++i) {
      pre.push_back(std::make_unique<PresignProtocol>(keys[i], dealer->endpoint(i)));
      ps.push_back(pre.back().get());
    }
    run_local(ps);
    std::vector<std::unique_ptr<Presignature>> out;
    for (auto& p : pre) out.push_back(p->take_presignature());
    return out;
  };
  // Different messages: detected in round 1.
  {
    auto pres = presign();
    SignOnlineProtocol a(keys[0], std::move(pres[0]), Bytes{'a'});
    SignOnlineProtocol b(keys[1], std::move(pres[1]), Bytes{'b'});
    REQUIRE_THROWS_CODE(run_local({&a, &b}), ErrorCode::Abort);
  }
  // A garbler that sends a wrong z share: either the MAC check on z or the
  // garbled-circuit output check aborts (or the attempt was rejected anyway).
  {
    auto pres = presign();
    pres[1]->y_q.val[3] = (pres[1]->y_q.val[3] + 1) % mldsa::Q;
    SignOnlineProtocol a(keys[0], std::move(pres[0]), Bytes{'m'});
    SignOnlineProtocol b(keys[1], std::move(pres[1]), Bytes{'m'});
    bool aborted = false;
    try {
      run_local({&a, &b});
    } catch (const Error& e) {
      aborted = e.code() == ErrorCode::Abort;
    }
    REQUIRE(aborted || a.outcome() == AttemptOutcome::Rejected);
  }
  // A presignature cannot be used twice.
  {
    auto pres = presign();
    Presignature* raw0 = pres[0].get();
    raw0->used = true;
    SignOnlineProtocol a(keys[0], std::move(pres[0]), Bytes{'m'});
    REQUIRE_THROWS_CODE(a.start(), ErrorCode::State);
  }
}
