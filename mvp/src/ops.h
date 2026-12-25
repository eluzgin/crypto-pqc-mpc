// Operations the parties run together, and the control messages that agree
// on them: a coordinator proposes, every party checks the proposal against its
// own state and policy and accepts or rejects, and only after all accept does
// the coordinator send START.
#pragma once

#include "pqc_mpc/preprocess.h"
#include "util.h"

namespace mvp {

// Review: every party checks a transaction (policy, and its operator if approval is
// manual) before any signing work is spent on it; nothing runs after it.
enum class OpKind : uint8_t { Setup = 1, Keygen = 2, Presign = 3, Sign = 4, Review = 5 };
const char* op_name(OpKind k);

struct Op {
  OpKind kind = OpKind::Setup;
  Bytes sid;               // session id (16 bytes)
  uint32_t coordinator = 0;
  uint8_t level = 44;      // ML-DSA level
  uint8_t cot = 0;         // ot::CotMode
  pqc_mpc::pre::Request req;  // keygen, presign
  Bytes key_id;            // presign, sign
  Bytes presig;            // sign: session id of the presignature
  Bytes tx;                // sign: canonical transaction
  Bytes encode() const;
  static Op decode(const Bytes& b);  // throws
};

enum class CtrlType : uint8_t { Propose = 1, Accept = 2, Reject = 3, Start = 4, Cancel = 5 };

}  // namespace mvp
