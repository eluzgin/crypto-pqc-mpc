// Demo: n-party threshold ML-DSA key generation and signing in one process.
//
//   pqc_mpc_demo [44|65|87] [n] [message] [outdir]
//
// Writes <outdir>/pk.der (SubjectPublicKeyInfo), msg.bin and sig.bin so the
// result can be checked with any FIPS 204 verifier, e.g. OpenSSL >= 3.5:
//   openssl pkeyutl -verify -pubin -inkey pk.der -keyform DER -rawin -in msg.bin -sigfile sig.bin
#include <chrono>
#include <cstdio>
#include <fstream>

#include "pqc_mpc/pqc_mpc.h"

using namespace pqc_mpc;
using Clock = std::chrono::steady_clock;

namespace {

void der_len(Bytes& out, size_t len) {
  if (len < 128) {
    out.push_back(uint8_t(len));
  } else if (len < 256) {
    out.push_back(0x81);
    out.push_back(uint8_t(len));
  } else {
    out.push_back(0x82);
    out.push_back(uint8_t(len >> 8));
    out.push_back(uint8_t(len));
  }
}

Bytes spki(mldsa::Level L, const Bytes& pk) {
  const uint8_t last = L == mldsa::Level::ML_DSA_44 ? 0x11 : L == mldsa::Level::ML_DSA_65 ? 0x12 : 0x13;
  Bytes alg = {0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last};
  Bytes bits = {0x03};
  der_len(bits, pk.size() + 1);
  bits.push_back(0x00);
  bits.insert(bits.end(), pk.begin(), pk.end());
  Bytes out = {0x30};
  der_len(out, alg.size() + bits.size());
  out.insert(out.end(), alg.begin(), alg.end());
  out.insert(out.end(), bits.begin(), bits.end());
  return out;
}

void write_file(const std::string& path, const Bytes& b) {
  std::ofstream f(path, std::ios::binary);
  f.write(reinterpret_cast<const char*>(b.data()), std::streamsize(b.size()));
}

double secs(Clock::time_point a, Clock::time_point b) { return std::chrono::duration<double>(b - a).count(); }

}  // namespace

int main(int argc, char** argv) {
  try {
    const auto L = mldsa::level_from_int(argc > 1 ? std::atoi(argv[1]) : 44);
    const uint32_t n = argc > 2 ? uint32_t(std::atoi(argv[2])) : 3;
    const std::string text = argc > 3 ? argv[3] : "post-quantum threshold signature";
    const std::string dir = argc > 4 ? argv[4] : ".";
    const Bytes msg(text.begin(), text.end());
    std::printf("crypto-pqc_mpc %s: %s, %u parties (lambda = %zu bits)\n", kVersion, mldsa::params(L).name, n,
                kLambdaBits);

    auto dealer = tmldsa::make_dealer(L, n);
    auto t0 = Clock::now();
    std::vector<std::unique_ptr<tmldsa::KeyGenProtocol>> kg;
    std::vector<Protocol*> ps;
    for (uint32_t i = 0; i < n; ++i) {
      kg.push_back(std::make_unique<tmldsa::KeyGenProtocol>(L, dealer->endpoint(i)));
      ps.push_back(kg.back().get());
    }
    uint64_t kb = run_local(ps);
    auto t1 = Clock::now();
    std::vector<std::shared_ptr<const tmldsa::KeyShare>> keys;
    for (auto& k : kg) keys.push_back(k->key_share());
    std::printf("keygen:  %.2f s, %.2f MB, pk %s...\n", secs(t0, t1), double(kb) / 1e6,
                to_hex(keys[0]->pk.data(), 8).c_str());

    // Presign / online split, so the online cost is visible.
    Bytes sig;
    uint32_t attempts = 0;
    double offline_s = 0, online_s = 0, offline_mb = 0, online_mb = 0;
    while (sig.empty()) {
      if (++attempts > 64) throw Error(ErrorCode::Crypto, "too many attempts");
      auto a = Clock::now();
      std::vector<std::unique_ptr<tmldsa::PresignProtocol>> pre;
      ps.clear();
      for (uint32_t i = 0; i < n; ++i) {
        pre.push_back(std::make_unique<tmldsa::PresignProtocol>(keys[i], dealer->endpoint(i)));
        ps.push_back(pre.back().get());
      }
      offline_mb += double(run_local(ps)) / 1e6;
      auto b = Clock::now();
      std::vector<std::unique_ptr<tmldsa::SignOnlineProtocol>> on;
      ps.clear();
      for (uint32_t i = 0; i < n; ++i) {
        on.push_back(std::make_unique<tmldsa::SignOnlineProtocol>(keys[i], pre[i]->take_presignature(), msg));
        ps.push_back(on.back().get());
      }
      online_mb += double(run_local(ps)) / 1e6;
      auto c = Clock::now();
      offline_s += secs(a, b);
      online_s += secs(b, c);
      std::printf("attempt %u: offline %.2f s, online %.3f s (%u rounds) -> %s\n", attempts, secs(a, b), secs(b, c),
                  ps[0]->rounds(), on[0]->outcome() == tmldsa::AttemptOutcome::Signed ? "signed" : "rejected");
      if (on[0]->outcome() == tmldsa::AttemptOutcome::Signed) sig = on[0]->signature();
    }
    std::printf("total:   offline %.2f s / %.1f MB, online %.3f s / %.2f MB, %u attempt(s)\n", offline_s, offline_mb,
                online_s, online_mb, attempts);
    const bool ok = mldsa::verify(L, keys[0]->pk, msg.data(), msg.size(), sig);
    std::printf("FIPS 204 verify: %s (signature %zu bytes)\n", ok ? "OK" : "FAILED", sig.size());
    write_file(dir + "/pk.der", spki(L, keys[0]->pk));
    write_file(dir + "/msg.bin", msg);
    write_file(dir + "/sig.bin", sig);
    return ok ? 0 : 1;
  } catch (const std::exception& e) {
    std::fprintf(stderr, "error: %s\n", e.what());
    return 2;
  }
}
