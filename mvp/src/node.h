// One party of the MVP: holds its key share, setup and presignatures, talks
// to the other parties over the TLS mesh, and serves a local control port.
#pragma once

#include <functional>
#include <set>

#include "ops.h"
#include "pqc_mpc/tmldsa.h"
#include "session.h"
#include "tx.h"

namespace mvp {

struct OpResult {
  bool ok = false;
  std::string error;
  bool signed_ok = false;  // sign: the attempt produced a signature
  Bytes signature;
};

class Node {
 public:
  explicit Node(const Config& cfg);
  void run();  // blocks

 private:
  using Emit = std::function<void(const std::string&)>;

  // ---- persistent state
  void load_state();
  void save_setup(const pqc_mpc::ot::OtSetup& s);
  void save_key(const pqc_mpc::tmldsa::KeyShare& k);
  std::string file(const std::string& name) const { return data_ + "/" + name; }

  // ---- agreement on operations
  void on_frame(uint32_t from, Frame&& f);
  void on_ctrl(uint32_t from, const Bytes& sid, const Bytes& body);
  void on_propose(uint32_t from, const Bytes& sid, const Bytes& payload);  // own thread: may wait
  void send_ctrl(uint32_t to, const Bytes& sid, CtrlType t, const Bytes& payload = {});
  void broadcast(FrameKind k, const Bytes& sid, const Bytes& body);
  // Checks an operation against local state and policy; on success reserves
  // what it needs (the preprocessing slot, the presignature). Returns "" or why not.
  std::string check_and_reserve(const Op& op, bool as_coordinator);
  void release(const Op& op);
  void lk_release_locked(const Op& op);  // with mu_ held
  OpResult coordinate(Op op, const Emit& emit);
  OpResult execute(const Op& op);  // runs the session; every party

  // ---- requests from the local operator
  void control_loop();
  void handle_client(int fd);
  void command(const std::string& line, const Emit& emit);
  void cmd_sign(const std::string& hex_json, const Emit& emit);
  OpResult run_presign(const Emit& emit);
  pqc_mpc::pre::Request request_for(OpKind k);
  void auto_presign_loop();
  void janitor_loop();
  std::string status();

  // ---- configuration
  uint32_t me_ = 0, n_ = 0;
  pqc_mpc::mldsa::Level level_;
  pqc_mpc::ot::CotMode cot_;
  std::string data_;
  Addr control_;
  Policy policy_;
  bool manual_ = false;
  int approval_timeout_ = 300;
  size_t auto_presign_ = 0;
  std::unique_ptr<Mesh> mesh_;
  Router router_;

  // ---- state, guarded by mu_
  std::mutex mu_;
  std::condition_variable cv_;
  std::shared_ptr<pqc_mpc::ot::OtSetup> setup_;
  std::shared_ptr<pqc_mpc::tmldsa::KeyShare> key_;
  std::map<Bytes, std::unique_ptr<pqc_mpc::tmldsa::Presignature>> presigs_;  // by presign session id
  std::set<Bytes> reserved_presigs_;
  bool prep_busy_ = false;  // a setup, keygen or presign is accepted or running
  std::set<Bytes> running_;  // sessions executing here
  struct Proposal {  // proposals from other coordinators
    Op op;
    bool accepted = false;
    std::chrono::steady_clock::time_point at;
  };
  std::map<Bytes, Proposal> proposals_;
  struct Pending {  // operations I coordinate, waiting for answers
    std::set<uint32_t> accepted;
    std::string rejected;
  };
  std::map<Bytes, Pending> pending_;
  std::map<std::string, std::chrono::steady_clock::time_point> approved_;  // tx id -> expiry
  std::map<Bytes, std::chrono::steady_clock::time_point> cancelled_;     // cancelled before checked
  std::map<OpKind, pqc_mpc::pre::Request> sized_;
};

}  // namespace mvp
