// Threshold ML-DSA ("Triptych", ePrint 2026/3084): n-of-n signing secure
// against a malicious adversary corrupting up to n-1 parties, producing
// standard FIPS 204 signatures under a standard FIPS 204 public key.
//
//   KeyGenProtocol      distributed key generation (Figure 7, top)
//   PresignProtocol     offline phase of one signing attempt (Phases 1-2):
//                       GMW evaluation of C_pre, authenticated garbling of C_post
//   SignOnlineProtocol  online phase of one attempt (Phase 3): 4 rounds
//   SignProtocol        repeats presign + online until an attempt succeeds
//
// Party 0 is the garbled-circuit evaluator (P_1 in the paper).
#pragma once

#include <memory>

#include "pqc_mpc/garble.h"
#include "pqc_mpc/mldsa.h"

namespace pqc_mpc::tmldsa {

using mldsa::Level;

struct TParams {
  Level level;
  const mldsa::Params* P;
  uint32_t p;       // smallest prime >= 2*beta + 1
  uint32_t b;       // ceil(log2 p)
  uint32_t a;       // log2(2*gamma1): bits of R_y
  uint32_t aq;      // 23: bits of a residue mod q
  uint32_t aw;      // bits of a w1 coefficient
  uint32_t ae;      // bits of an eta-bounded edaBit
  uint32_t w0bits;  // bits of u_w = gamma2 - w0  (= bitlen(2*gamma2))
  uint32_t m;       // (q-1) / (2*gamma2)
  uint32_t qbits;   // bitlen(m)
  uint32_t theta_q, theta_p;
  size_t nz() const { return size_t(P->l) * mldsa::N; }
  size_t nw() const { return size_t(P->k) * mldsa::N; }
};
const TParams& tparams(Level level);

// ---- circuits (Figure 9 / Appendix 7) -----------------------------------------
// C_pre on one low-bit coefficient. Secret inputs: R_w (23 bits), R_S (b), B.
// Public inputs: delta_w (23). Outputs: w1 (aw), M (b), K.
Circuit build_cpre_w(const TParams& tp);
// C_pre on one response coefficient. Secret inputs: R_y (a), R_S (b), B. Outputs: M (b), K.
Circuit build_cpre_z(const TParams& tp);
// C_post over all (l+k)N coefficients. Secret inputs per coefficient: M (b), K.
// Public inputs per coefficient: delta_H (b), epsilon. Output: r.
Circuit build_cpost(const TParams& tp);
// (R - T) mod p on one coefficient: secret R (abits), T (b); output b bits.
Circuit build_modsub(uint32_t abits, uint32_t b, uint32_t p);
// Test helper: C_pre_w without the masking step, outputs w1 (aw) and u_w (w0bits).
Circuit build_cpre_w_debug(const TParams& tp);
// Test helper: M, K from u (width ubits) for bound gamma. Secret: u, R_S (b), B.
Circuit build_mk_debug(const TParams& tp, uint32_t ubits, uint64_t gamma);
// Cached shared instances.
std::shared_ptr<const Circuit> cpost_circuit(Level level);
const Circuit& cpre_w_circuit(Level level);
const Circuit& cpre_z_circuit(Level level);

// Dealer for n parties with MAC keys for q and p.
std::shared_ptr<TrustedDealer> make_dealer(Level level, uint32_t n);

// ---- key material -------------------------------------------------------------
struct KeyShare {
  Level level = Level::ML_DSA_44;
  uint32_t n = 0, me = 0;
  Bytes pk;                 // standard FIPS 204 public key
  mldsa::PolyVec t;         // t = A s + e (public to the signers)
  GlobalKeys gk;            // this party's MAC keys
  ArithShares s_q, e_q;     // [s]_q, [e]_q
  ArithShares s_p, e_p;     // [s]_p, [e]_p
  BoolShares lsb_s, lsb_e;  // parities of s and e (= LSB of eta - s, eta even)

  // derived
  uint8_t rho[32] = {};
  mldsa::PolyVec t1, t0;
  Bytes tr;
  mldsa::Matrix A_hat;

  Bytes key_id() const;  // SHA3-256(pk)
  Bytes serialize() const;
  static std::shared_ptr<KeyShare> deserialize(const Bytes& b);
  void derive();  // recomputes rho, t1, t0, tr, A_hat from pk and t
};

// One party's state for a single signing attempt. Must never be used twice:
// two responses for the same y would reveal the key. In-memory only.
struct Presignature {
  Bytes key_id;
  Bytes sid;
  ArithShares y_q;               // [y]_q
  ArithShares rs_p;              // [R_S]_p
  BoolShares b;                  // [B]_2
  std::vector<BoolShares> w1;    // aw bit-planes of [w1]_2 (kN each)
  GarbledCircuit gc;             // garbled C_post
  bool used = false;
};

enum class AttemptOutcome { Pending, Signed, Rejected };

// ---- protocols ------------------------------------------------------------------
class KeyGenProtocol : public Protocol {
 public:
  KeyGenProtocol(Level level, std::shared_ptr<CorrelatedRandomness> cr);
  std::shared_ptr<KeyShare> key_share() const;

 protected:
  Task<void> body() override;

 private:
  Level level_;
  std::shared_ptr<CorrelatedRandomness> cr_;
  std::shared_ptr<KeyShare> result_;
};

class PresignProtocol : public Protocol {
 public:
  PresignProtocol(std::shared_ptr<const KeyShare> key, std::shared_ptr<CorrelatedRandomness> cr);
  std::unique_ptr<Presignature> take_presignature();

 protected:
  Task<void> body() override;

 private:
  std::shared_ptr<const KeyShare> key_;
  std::shared_ptr<CorrelatedRandomness> cr_;
  std::unique_ptr<Presignature> result_;
};

class SignOnlineProtocol : public Protocol {
 public:
  SignOnlineProtocol(std::shared_ptr<const KeyShare> key, std::unique_ptr<Presignature> pre, Bytes message,
                     Bytes context = {});
  AttemptOutcome outcome() const { return outcome_; }
  const Bytes& signature() const;

 protected:
  Task<void> body() override;

 private:
  std::shared_ptr<const KeyShare> key_;
  std::unique_ptr<Presignature> pre_;
  Bytes mprime_;
  AttemptOutcome outcome_ = AttemptOutcome::Pending;
  Bytes sig_;
};

class SignProtocol : public Protocol {
 public:
  SignProtocol(std::shared_ptr<const KeyShare> key, std::shared_ptr<CorrelatedRandomness> cr, Bytes message,
               Bytes context = {}, uint32_t max_attempts = 64);
  const Bytes& signature() const;
  uint32_t attempts() const { return attempts_; }

 protected:
  Task<void> body() override;

 private:
  std::shared_ptr<const KeyShare> key_;
  std::shared_ptr<CorrelatedRandomness> cr_;
  Bytes mprime_;
  uint32_t max_attempts_;
  uint32_t attempts_ = 0;
  Bytes sig_;
};

// Coroutine building blocks (usable inside custom protocols).
Task<std::shared_ptr<KeyShare>> run_keygen(Protocol& P, Level level, CorrelatedRandomness& cr);
Task<std::unique_ptr<Presignature>> run_presign(Protocol& P, const KeyShare& ks, CorrelatedRandomness& cr);
// Returns the signature, or an empty Bytes if the attempt was rejected.
Task<Bytes> run_sign_online(Protocol& P, const KeyShare& ks, Presignature& ps, const Bytes& mprime);

}  // namespace pqc_mpc::tmldsa
