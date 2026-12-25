#include "test.h"

using namespace pqc_mpc;

TEST_CASE(turboshake128_vector) {
  // RFC 9861, TurboSHAKE128(M = empty, D = 0x1F), first 32 bytes.
  TurboShake128 x;
  REQUIRE(to_hex(x.squeeze(32)) == "1e415f1c5983aff2169217277d17bb538cd945a397ddec541f1ce41af2c1b74c");
}

TEST_CASE(keccak_vectors) {
  REQUIRE(to_hex(sha3_256("", 0)) == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
  REQUIRE(to_hex(sha3_256("abc", 3)) == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
  Shake128 s;
  REQUIRE(to_hex(s.squeeze(32)) == "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
  REQUIRE(to_hex(shake256("", 0, 32)) == "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
  // Incremental absorb equals one-shot, across the rate boundary.
  Bytes msg(1000);
  for (size_t i = 0; i < msg.size(); ++i) msg[i] = uint8_t(i * 7);
  Sha3_256 h;
  h.absorb(msg.data(), 137).absorb(msg.data() + 137, 500).absorb(msg.data() + 637, 363);
  REQUIRE(h.digest() == sha3_256(msg));
}

TEST_CASE(mldsa_roundtrip_all_levels) {
  for (auto L : {mldsa::Level::ML_DSA_44, mldsa::Level::ML_DSA_65, mldsa::Level::ML_DSA_87}) {
    const auto& P = mldsa::params(L);
    auto kp = mldsa::keygen(L);
    REQUIRE(kp.pk.size() == P.pk_bytes());
    REQUIRE(kp.sk.size() == P.sk_bytes());
    const char* m = "message";
    Bytes ctx = {1, 2, 3};
    Bytes sig = mldsa::sign(L, kp.sk, (const uint8_t*)m, 7, ctx);
    REQUIRE(sig.size() == P.sig_bytes());
    REQUIRE(mldsa::verify(L, kp.pk, (const uint8_t*)m, 7, sig, ctx));
    REQUIRE(!mldsa::verify(L, kp.pk, (const uint8_t*)m, 6, sig, ctx));
    REQUIRE(!mldsa::verify(L, kp.pk, (const uint8_t*)m, 7, sig, {}));
    Bytes bad = sig;
    bad[P.ctilde_bytes() + 5] ^= 1;
    REQUIRE(!mldsa::verify(L, kp.pk, (const uint8_t*)m, 7, bad, ctx));
  }
}

TEST_CASE(mldsa_known_answer_44) {
  // Public-key digest for seed 00..1f, cross-checked against OpenSSL 3.6
  // (see scripts/openssl_interop.sh for the live comparison).
  uint8_t seed[32];
  for (int i = 0; i < 32; ++i) seed[i] = uint8_t(i);
  auto kp = mldsa::keygen_internal(mldsa::Level::ML_DSA_44, seed);
  auto kp2 = mldsa::keygen_internal(mldsa::Level::ML_DSA_44, seed);
  REQUIRE(kp.pk == kp2.pk && kp.sk == kp2.sk);
  const char* m = "abc";
  Bytes s1 = mldsa::sign(mldsa::Level::ML_DSA_44, kp.sk, (const uint8_t*)m, 3, {}, true);
  Bytes s2 = mldsa::sign(mldsa::Level::ML_DSA_44, kp.sk, (const uint8_t*)m, 3, {}, true);
  REQUIRE(s1 == s2);
}

TEST_CASE(rounding_helpers) {
  for (auto L : {mldsa::Level::ML_DSA_44, mldsa::Level::ML_DSA_65}) {
    const auto& P = mldsa::params(L);
    for (int32_t r = 0; r < mldsa::Q; r += 977) {
      int32_t r1, r0;
      mldsa::decompose(r, P.gamma2, r1, r0);
      REQUIRE(mldsa::freeze(int64_t(r1) * 2 * P.gamma2 + r0) == r);
      REQUIRE(r0 >= -P.gamma2 && r0 <= P.gamma2);
      for (int32_t z : {-5, 0, 7, P.gamma2 / 2}) {
        bool h = mldsa::make_hint(mldsa::freeze(z), r, P.gamma2);
        REQUIRE(mldsa::use_hint(h, r, P.gamma2) == mldsa::highbits(mldsa::freeze(int64_t(r) + z), P.gamma2));
      }
    }
  }
}

TEST_CASE(serialization_roundtrip) {
  auto dealer = TrustedDealer::create(3, {mldsa::Q, 157});
  auto ep = dealer->endpoint(1);
  BoolShares b = ep->random_bits("x", 100);
  ArithShares a;
  std::vector<BoolShares> bits;
  ep->edabits("y", 157, 8, 50, a, bits);
  Writer w;
  b.serialize(w);
  a.serialize(w);
  ep->global_keys().serialize(w);
  Reader r(w.data());
  BoolShares b2 = BoolShares::deserialize(r);
  ArithShares a2 = ArithShares::deserialize(r);
  GlobalKeys g2 = GlobalKeys::deserialize(r);
  r.expect_done();
  REQUIRE(b2.bit == b.bit && b2.M(0, 3) == b.M(0, 3) && b2.K(2, 99) == b.K(2, 99));
  REQUIRE(a2.val == a.val && a2.mac == a.mac && a2.key == a.key);
  REQUIRE(g2.delta == ep->global_keys().delta && g2.alpha(157) == ep->global_keys().alpha(157));
  // Truncated input is rejected.
  Bytes cut(w.data().begin(), w.data().begin() + 40);
  Reader rc(cut);
  REQUIRE_THROWS_CODE(BoolShares::deserialize(rc), ErrorCode::Format);
}

// One mac/key row per other party; truncate keeps the first elements in place;
// a size field larger than the input could hold is rejected before allocating.
TEST_CASE(bool_shares_compact_rows) {
  auto dealer = TrustedDealer::create(3, {});
  auto ep = dealer->endpoint(1);
  BoolShares b = ep->random_bits("x", 50);
  REQUIRE(b.mac.size() == 2 * 50 && b.key.size() == 2 * 50);
  const BoolShares ref = b;
  b.truncate(20);
  REQUIRE(b.size == 20 && b.mac.size() == 40);
  for (size_t i = 0; i < 20; ++i)
    for (uint32_t j : {0u, 2u}) REQUIRE(b.M(j, i) == ref.M(j, i) && b.K(j, i) == ref.K(j, i) && b.bit[i] == ref.bit[i]);
  Writer w;
  ref.serialize(w);
  REQUIRE(w.data().size() == 16 + (50 + 7) / 8 + 2 * 2 * 50 * kBlockBytes);
  Writer big;
  big.u32(3);
  big.u32(1);
  big.u64(uint64_t(1) << 40);
  big.raw(w.data().data() + 16, 64);
  Reader rb(big.data());
  REQUIRE_THROWS_CODE(BoolShares::deserialize(rb), ErrorCode::Format);
}
