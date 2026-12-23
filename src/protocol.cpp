#include "pqc_mpc/protocol.h"

#include <deque>

namespace pqc_mpc {

namespace {
constexpr uint32_t kMsgMagic = 0x504d5150;  // "PQMP"
constexpr uint32_t kMsgVersion = 1;
}  // namespace

Bytes Message::serialize() const {
  Writer w;
  w.u32(kMsgMagic);
  w.u32(kMsgVersion);
  w.u32(protocol);
  w.u32(from);
  w.u32(to);
  w.u32(round);
  w.bytes(payload);
  return w.take();
}

Message Message::deserialize(const Bytes& b) {
  Reader r(b);
  check(r.u32() == kMsgMagic, ErrorCode::Format, "message: bad magic");
  check(r.u32() == kMsgVersion, ErrorCode::Format, "message: unsupported version");
  Message m;
  m.protocol = r.u32();
  m.from = r.u32();
  m.to = r.u32();
  m.round = r.u32();
  m.payload = r.bytes();
  r.expect_done();
  return m;
}

Protocol::Protocol(uint32_t n, uint32_t me, uint32_t type_code) : n_(n), me_(me), type_(type_code) {
  check(n >= 2 && me < n, ErrorCode::BadArg, "protocol: bad party index");
}

Protocol::~Protocol() = default;

std::vector<bool> Protocol::everyone_else() const {
  std::vector<bool> v(n_, true);
  v[me_] = false;
  return v;
}

std::vector<bool> Protocol::only(uint32_t j) const {
  std::vector<bool> v(n_, false);
  if (j != me_) v[j] = true;
  return v;
}

Protocol::ExchangeAwaiter Protocol::exchange(Outbox out, std::vector<bool> expect) {
  check(out.size() == n_ && expect.size() == n_, ErrorCode::BadArg, "exchange: wrong vector sizes");
  check(!expect[me_], ErrorCode::BadArg, "exchange: cannot expect a message from self");
  for (uint32_t j = 0; j < n_; ++j) {
    if (j == me_ || !out[j]) continue;
    Message m;
    m.protocol = type_;
    m.from = me_;
    m.to = j;
    m.round = round_;
    m.payload = std::move(*out[j]);
    outbox_.push_back(std::move(m));
  }
  bool any = false;
  for (bool e : expect) any = any || e;
  if (!any) {
    received_.assign(n_, Bytes{});
    ++round_;
    return ExchangeAwaiter{this, true};
  }
  expect_ = std::move(expect);
  waiting_ = true;
  return ExchangeAwaiter{this, false};
}

void Protocol::resume(std::coroutine_handle<> h) {
  h.resume();
  auto root = root_->handle();
  if (root.done()) {
    done_ = true;
    waiting_ = false;
    if (root.promise().exc) {
      failed_ = true;
      std::rethrow_exception(root.promise().exc);
    }
  }
}

std::vector<Message> Protocol::drain() {
  while (!done_ && waiting_) {
    bool all = true;
    for (uint32_t j = 0; j < n_ && all; ++j)
      if (expect_[j] && !inbox_.count({round_, j})) all = false;
    if (!all) break;
    received_.assign(n_, Bytes{});
    for (uint32_t j = 0; j < n_; ++j) {
      if (!expect_[j]) continue;
      auto it = inbox_.find({round_, j});
      received_[j] = std::move(it->second);
      inbox_.erase(it);
    }
    ++round_;
    waiting_ = false;
    auto h = std::exchange(pending_, {});
    resume(h);
  }
  return std::exchange(outbox_, {});
}

std::vector<Message> Protocol::start() {
  check(!started_, ErrorCode::State, "protocol already started");
  started_ = true;
  root_.emplace(body());
  resume(root_->handle());
  return drain();
}

std::vector<Message> Protocol::step(const std::vector<Message>& incoming) {
  check(started_, ErrorCode::State, "protocol not started");
  check(!failed_, ErrorCode::State, "protocol already failed");
  for (const auto& m : incoming) {
    check(!done_, ErrorCode::State, "protocol already finished");
    check(m.protocol == type_, ErrorCode::BadArg, "message for a different protocol");
    check(m.to == me_, ErrorCode::BadArg, "message addressed to another party");
    check(m.from < n_ && m.from != me_, ErrorCode::BadArg, "message from invalid party");
    check(m.round >= round_, ErrorCode::BadArg, "message for a past round");
    auto key = std::make_pair(m.round, m.from);
    check(!inbox_.count(key), ErrorCode::BadArg, "duplicate message");
    inbox_[key] = m.payload;
  }
  return drain();
}

Outbox make_outbox(std::vector<Writer>& w, const std::vector<bool>& to) {
  Outbox o(w.size());
  for (size_t j = 0; j < w.size(); ++j)
    if (to[j]) o[j] = w[j].take();
  return o;
}

uint64_t run_local(const std::vector<Protocol*>& ps) {
  std::deque<Message> q;
  uint64_t bytes = 0;
  for (auto* p : ps)
    for (auto& m : p->start()) q.push_back(std::move(m));
  while (!q.empty()) {
    Message m = std::move(q.front());
    q.pop_front();
    check(m.to < ps.size(), ErrorCode::BadArg, "run_local: bad destination");
    bytes += m.payload.size();
    for (auto& o : ps[m.to]->step({m})) q.push_back(std::move(o));
  }
  for (auto* p : ps) check(p->finished(), ErrorCode::State, "run_local: protocol stalled");
  return bytes;
}

}  // namespace pqc_mpc
