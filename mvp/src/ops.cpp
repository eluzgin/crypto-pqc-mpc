#include "ops.h"

namespace mvp {

const char* op_name(OpKind k) {
  switch (k) {
    case OpKind::Setup: return "setup";
    case OpKind::Keygen: return "keygen";
    case OpKind::Presign: return "presign";
    case OpKind::Sign: return "sign";
    case OpKind::Review: return "review";
  }
  return "?";
}

Bytes Op::encode() const {
  pqc_mpc::Writer w;
  w.u8(uint8_t(kind));
  w.bytes(sid);
  w.u32(coordinator);
  w.u8(level);
  w.u8(cot);
  w.u64(req.bits);
  w.u64(req.triples);
  w.u64(req.chunk);
  w.u32(uint32_t(req.edabits.size()));
  for (auto& e : req.edabits) {
    w.u32(e.modulus);
    w.u32(e.nbits);
    w.u64(e.count);
  }
  w.bytes(key_id);
  w.bytes(presig);
  w.bytes(tx);
  return w.take();
}

Op Op::decode(const Bytes& b) {
  pqc_mpc::Reader r(b);
  Op o;
  const uint8_t k = r.u8();
  if (k < 1 || k > 5) throw std::runtime_error("unknown operation");
  o.kind = OpKind(k);
  o.sid = r.bytes();
  o.coordinator = r.u32();
  o.level = r.u8();
  o.cot = r.u8();
  o.req.bits = r.u64();
  o.req.triples = r.u64();
  o.req.chunk = r.u64();
  const uint32_t ne = r.u32();
  if (ne > 16) throw std::runtime_error("too many edaBit kinds");
  for (uint32_t i = 0; i < ne; ++i) {
    pqc_mpc::pre::EdaSpec e;
    e.modulus = r.u32();
    e.nbits = r.u32();
    e.count = r.u64();
    o.req.edabits.push_back(e);
  }
  o.key_id = r.bytes();
  o.presig = r.bytes();
  o.tx = r.bytes();
  r.expect_done();
  if (o.sid.size() != 16) throw std::runtime_error("bad session id");
  return o;
}

}  // namespace mvp
