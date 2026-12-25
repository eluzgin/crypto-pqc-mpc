#include "session.h"

#include <chrono>

namespace mvp {

void Router::deliver(uint32_t from, const Bytes& sid, uint8_t stage, const Bytes& body) {
  pqc_mpc::Message m;
  try {
    m = pqc_mpc::Message::deserialize(body);
  } catch (const std::exception& e) {
    log("dropped malformed message from node " + std::to_string(from) + ": " + e.what());
    return;
  }
  if (m.from != from || m.to != me_) {
    log("dropped message from node " + std::to_string(from) + " with wrong sender or recipient fields");
    return;
  }
  std::lock_guard<std::mutex> g(mu_);
  if (closed_.count(sid)) return;
  boxes_[sid].q[stage].push_back(std::move(m));
  cv_.notify_all();
}

void Router::abort(const Bytes& sid, const std::string& why) {
  std::lock_guard<std::mutex> g(mu_);
  if (closed_.count(sid)) return;
  auto& b = boxes_[sid];
  if (b.aborted.empty()) b.aborted = why.empty() ? "aborted" : why;
  cv_.notify_all();
}

std::vector<pqc_mpc::Message> Router::wait(const Bytes& sid, uint8_t stage, int timeout_s) {
  std::unique_lock<std::mutex> lk(mu_);
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_s);
  for (;;) {
    auto& b = boxes_[sid];
    if (!b.aborted.empty()) throw std::runtime_error("session aborted by a peer: " + b.aborted);
    auto& q = b.q[stage];
    if (!q.empty()) {
      std::vector<pqc_mpc::Message> v(std::make_move_iterator(q.begin()), std::make_move_iterator(q.end()));
      q.clear();
      return v;
    }
    if (cv_.wait_until(lk, deadline) == std::cv_status::timeout)
      throw std::runtime_error("timed out waiting for peers (" + std::to_string(timeout_s) + " s)");
  }
}

void Router::close(const Bytes& sid) {
  std::lock_guard<std::mutex> g(mu_);
  boxes_.erase(sid);
  closed_.insert(sid);
}

void run_protocol(Mesh& mesh, Router& router, const Bytes& sid, uint8_t stage, pqc_mpc::Protocol& p, int timeout_s) {
  auto send_all = [&](const std::vector<pqc_mpc::Message>& out) {
    for (const auto& m : out) mesh.send(m.to, FrameKind::Mpc, sid, stage, m.serialize());
  };
  send_all(p.start());
  while (!p.finished()) send_all(p.step(router.wait(sid, stage, timeout_s)));
}

}  // namespace mvp
