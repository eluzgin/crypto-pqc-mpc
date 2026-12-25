#include "node.h"

#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstring>
#include <filesystem>
#include <thread>

#include "pqc_mpc/parallel.h"

namespace mvp {

using namespace pqc_mpc;
using Clock = std::chrono::steady_clock;

namespace {

Bytes spki(mldsa::Level L, const Bytes& pk) {
  auto der_len = [](Bytes& out, size_t len) {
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
  };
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

std::string short_id(const Bytes& sid) { return hex(sid).substr(0, 8); }

std::string secs(Clock::time_point t0) {
  const double s = std::chrono::duration<double>(Clock::now() - t0).count();
  char b[32];
  std::snprintf(b, sizeof b, "%.1f s", s);
  return b;
}

// Requests a coordinator may ask for: generous bounds, against resource abuse.
std::string check_request(const pre::Request& r, uint32_t p) {
  if (r.bits > (size_t(1) << 22) || r.triples > (size_t(1) << 25)) return "preprocessing request too large";
  if (r.chunk < (size_t(1) << 10) || r.chunk > (size_t(1) << 22)) return "bad preprocessing chunk size";
  for (auto& e : r.edabits)
    if ((e.modulus != mldsa::Q && e.modulus != p) || e.nbits < 1 || e.nbits > 32 || e.count > (size_t(1) << 20))
      return "bad edaBit request";
  return "";
}

}  // namespace

Node::Node(const Config& cfg) : router_(uint32_t(cfg.num("id", 0))) {
  me_ = uint32_t(cfg.num("id", 0));
  set_log_prefix("node" + std::to_string(me_));
  std::vector<PeerInfo> peers;
  for (const std::string& line : cfg.all("peer")) {
    const auto parts = split(line, ' ');
    if (parts.size() != 2) throw std::runtime_error("config: peer = <id> <host:port>");
    peers.push_back({uint32_t(std::stoul(parts[0])), Addr::parse(parts[1])});
  }
  n_ = uint32_t(peers.size() + 1);
  if (n_ < 2) throw std::runtime_error("config: need at least one peer");
  std::set<uint32_t> ids{me_};
  for (auto& p : peers) ids.insert(p.id);
  if (ids.size() != n_ || *ids.rbegin() != n_ - 1) throw std::runtime_error("config: party ids must be 0..n-1, each once");

  const uint64_t lv = cfg.num("level", 44);
  if (lv != 44 && lv != 65 && lv != 87) throw std::runtime_error("config: level must be 44, 65 or 87");
  level_ = mldsa::Level(lv);
  const std::string cot = cfg.get("cot", "iknp");
  if (cot != "iknp" && cot != "silent") throw std::runtime_error("config: cot must be iknp or silent");
  cot_ = cot == "silent" ? ot::CotMode::Silent : ot::CotMode::Iknp;
  data_ = cfg.path("data_dir");
  make_dirs(data_ + "/signed");
  control_ = Addr::parse(cfg.get("control", "127.0.0.1:" + std::to_string(7200 + me_)));
  if (cfg.num("control_allow_remote", 0) == 0 && control_.host != "127.0.0.1" && control_.host != "localhost" &&
      control_.host != "::1")
    throw std::runtime_error("config: the control port must be on 127.0.0.1 (set control_allow_remote = 1 to override)");
  manual_ = cfg.get("approval", "auto") == "manual";
  approval_timeout_ = int(cfg.num("approval_timeout", 300));
  auto_presign_ = cfg.num("auto_presign", 0);
  if (cfg.has("policy.max_amount")) policy_.max_amount = cfg.num("policy.max_amount", UINT64_MAX);
  policy_.assets = split(cfg.get("policy.assets"), ',');
  policy_.allow_to = split(cfg.get("policy.allow_to"), ',');
  if (cfg.has("threads")) set_threads(unsigned(cfg.num("threads", 0)));

  TlsConfig tls;
  tls.ca = cfg.path("ca");
  tls.cert = cfg.path("cert");
  tls.key = cfg.path("key");
  tls.groups = cfg.get("tls_groups", tls.groups);
  mesh_ = std::make_unique<Mesh>(me_, Addr::parse(cfg.need("listen")), peers, tls,
                                 [this](uint32_t from, Frame&& f) { on_frame(from, std::move(f)); });
  load_state();
  // Build the shared circuits once, before any session thread can race on them.
  tmldsa::cpost_circuit(level_);
  tmldsa::cpre_w_circuit(level_);
  tmldsa::cpre_z_circuit(level_);
}

// ------------------------------------------------------------------- state

void Node::load_state() {
  if (file_exists(file("setup.bin"))) {
    setup_ = ot::OtSetup::deserialize(read_file(file("setup.bin")));
    if (setup_->n != n_ || setup_->me != me_) throw std::runtime_error("setup.bin is for a different party");
    setup_->cot_mode = cot_;
  }
  if (file_exists(file("key.bin"))) {
    key_ = tmldsa::KeyShare::deserialize(read_file(file("key.bin")));
    if (key_->n != n_ || key_->me != me_ || key_->level != level_)
      throw std::runtime_error("key.bin does not match this party's configuration");
  }
}

void Node::save_setup(const ot::OtSetup& s) { write_file_atomic(file("setup.bin"), s.serialize()); }

void Node::save_key(const tmldsa::KeyShare& k) {
  write_file_atomic(file("key.bin"), k.serialize());
  write_file_atomic(file("pubkey.bin"), k.pk);
  write_file_atomic(file("pubkey.der"), spki(level_, k.pk));
}

// --------------------------------------------------------------- messaging

void Node::on_frame(uint32_t from, Frame&& f) {
  switch (f.kind) {
    case FrameKind::Mpc:
      router_.deliver(from, f.sid, f.stage, f.body);
      break;
    case FrameKind::Abort:
      router_.abort(f.sid, "node " + std::to_string(from) + ": " + std::string(f.body.begin(), f.body.end()));
      break;
    case FrameKind::Ctrl:
      try {
        on_ctrl(from, f.sid, f.body);
      } catch (const std::exception& e) {
        log("bad control message from node " + std::to_string(from) + ": " + e.what());
      }
      break;
    default:
      log("unknown frame kind from node " + std::to_string(from));
  }
}

void Node::send_ctrl(uint32_t to, const Bytes& sid, CtrlType t, const Bytes& payload) {
  Bytes body{uint8_t(t)};
  body.insert(body.end(), payload.begin(), payload.end());
  mesh_->send(to, FrameKind::Ctrl, sid, 0, std::move(body));
}

void Node::broadcast(FrameKind k, const Bytes& sid, const Bytes& body) {
  for (uint32_t j : mesh_->peers()) {
    try {
      mesh_->send(j, k, sid, 0, body);
    } catch (const std::exception& e) {
      log(std::string("could not reach node ") + std::to_string(j) + ": " + e.what());
    }
  }
}

void Node::on_ctrl(uint32_t from, const Bytes& sid, const Bytes& body) {
  if (body.empty()) throw std::runtime_error("empty");
  const CtrlType t = CtrlType(body[0]);
  const Bytes payload(body.begin() + 1, body.end());
  switch (t) {
    case CtrlType::Propose:
      // Checking may wait for a session that is still finishing here, so not on the network thread.
      std::thread([this, from, sid, payload] {
        try {
          on_propose(from, sid, payload);
        } catch (const std::exception& e) {
          log("bad proposal from node " + std::to_string(from) + ": " + e.what());
        }
      }).detach();
      break;
    case CtrlType::Accept:
    case CtrlType::Reject: {
      std::lock_guard<std::mutex> g(mu_);
      auto it = pending_.find(sid);
      if (it == pending_.end()) return;
      if (t == CtrlType::Accept)
        it->second.accepted.insert(from);
      else if (it->second.rejected.empty())
        it->second.rejected = payload.empty() ? "rejected by node " + std::to_string(from)
                                              : std::string(payload.begin(), payload.end());
      cv_.notify_all();
      break;
    }
    case CtrlType::Start: {
      Op op;
      {
        std::lock_guard<std::mutex> g(mu_);
        auto it = proposals_.find(sid);
        if (it == proposals_.end() || !it->second.accepted || it->second.op.coordinator != from) {
          const std::string r = "node " + std::to_string(me_) + " has no accepted proposal for this session";
          mesh_->send(from, FrameKind::Abort, sid, 0, Bytes(r.begin(), r.end()));
          return;
        }
        op = it->second.op;
        proposals_.erase(it);
      }
      std::thread([this, op] { execute(op); }).detach();
      break;
    }
    case CtrlType::Cancel: {
      Op op;
      bool held = false;
      {
        std::lock_guard<std::mutex> g(mu_);
        auto it = proposals_.find(sid);
        if (it == proposals_.end()) {
          cancelled_[sid] = Clock::now();
          return;
        }
        if (it->second.op.coordinator != from) return;
        op = it->second.op;
        held = it->second.accepted;
        proposals_.erase(it);
      }
      if (held) release(op);
      if (op.kind != OpKind::Review)  // a finished review is cleared with Cancel too
        log(std::string(op_name(op.kind)) + " " + short_id(sid) + " cancelled by node " + std::to_string(from));
      break;
    }
    default:
      throw std::runtime_error("unknown control type");
  }
}

void Node::on_propose(uint32_t from, const Bytes& sid, const Bytes& payload) {
  Op op = Op::decode(payload);
  if (op.sid != sid || op.coordinator != from) throw std::runtime_error("proposal fields do not match its sender");
  if ((op.kind == OpKind::Sign || op.kind == OpKind::Review) && manual_) {
    // Ask the operator, unless this exact transaction was approved recently.
    Tx tx = Tx::parse_canonical(op.tx);
    bool approved;
    {
      std::lock_guard<std::mutex> g(mu_);
      auto it = approved_.find(tx.id());
      approved = it != approved_.end() && it->second > Clock::now();
      if (!approved) proposals_[sid] = Proposal{op, false, Clock::now()};
    }
    if (!approved) {
      const std::string why = policy_.check(tx);
      if (!why.empty()) {
        {
          std::lock_guard<std::mutex> g(mu_);
          proposals_.erase(sid);
        }
        log("refused " + tx.describe() + ": " + why);
        std::string r = "node " + std::to_string(me_) + ": " + why;
        send_ctrl(from, sid, CtrlType::Reject, Bytes(r.begin(), r.end()));
        return;
      }
      log("APPROVAL NEEDED (request " + short_id(sid) + " from node " + std::to_string(from) + "): " +
          tx.describe() + "  ->  pqmpc ctl " + control_.str() + " approve " + short_id(sid) + "  (or deny)");
      return;
    }
  }
  const std::string why = check_and_reserve(op, false);
  if (!why.empty()) {
    log("refused " + std::string(op_name(op.kind)) + " " + short_id(sid) + " from node " + std::to_string(from) +
        ": " + why);
    std::string r = "node " + std::to_string(me_) + ": " + why;
    send_ctrl(from, sid, CtrlType::Reject, Bytes(r.begin(), r.end()));
    return;
  }
  {
    std::lock_guard<std::mutex> g(mu_);
    if (cancelled_.count(sid)) {  // the coordinator gave up while this party was checking
      lk_release_locked(op);
      return;
    }
    proposals_[sid] = Proposal{op, true, Clock::now()};
  }
  if (op.kind == OpKind::Review) {
    const Tx tx = Tx::parse_canonical(op.tx);
    log("approved by policy: " + tx.describe());
    std::lock_guard<std::mutex> g(mu_);
    approved_[tx.id()] = Clock::now() + std::chrono::minutes(10);
  }
  send_ctrl(from, sid, CtrlType::Accept);
}

std::string Node::check_and_reserve(const Op& op, bool) {
  std::unique_lock<std::mutex> lk(mu_);
  if (op.level != uint8_t(level_)) return "ML-DSA level mismatch (this party uses ML-DSA-" + std::to_string(int(level_)) + ")";
  if (op.kind == OpKind::Review) {
    try {
      return policy_.check(Tx::parse_canonical(op.tx));
    } catch (const std::exception& e) {
      return e.what();
    }
  }
  const bool prep = op.kind != OpKind::Sign;
  if (prep && op.cot != uint8_t(cot_)) return "OT mode mismatch (this party is configured differently)";
  // Other parties may finish a session a moment later than its coordinator:
  // give a preprocessing run that is ending here a little time.
  if (prep) cv_.wait_for(lk, std::chrono::seconds(30), [&] { return !prep_busy_; });
  if (prep && prep_busy_) return "busy with another preprocessing run";
  const uint32_t p = tmldsa::tparams(level_).p;
  switch (op.kind) {
    case OpKind::Setup:
      if (setup_ && !setup_->retired) return "already set up";
      break;
    case OpKind::Keygen:
      if (!setup_ || setup_->retired) return "no usable setup (run setup)";
      if (key_) return "already holds a key share";
      if (auto r = check_request(op.req, p); !r.empty()) return r;
      break;
    case OpKind::Presign:
      if (!setup_ || setup_->retired) return "no usable setup (run setup, then keygen)";
      if (!key_ || key_->key_id() != op.key_id) return "does not hold this key";
      if (auto r = check_request(op.req, p); !r.empty()) return r;
      break;
    case OpKind::Review:
      return "";
    case OpKind::Sign: {
      if (!key_ || key_->key_id() != op.key_id) return "does not hold this key";
      // The presign session that makes it may still be finishing here.
      cv_.wait_for(lk, std::chrono::seconds(60), [&] { return presigs_.count(op.presig) || !running_.count(op.presig); });
      if (!presigs_.count(op.presig)) return "unknown presignature";
      if (reserved_presigs_.count(op.presig)) return "presignature in use";
      try {
        const Tx tx = Tx::parse_canonical(op.tx);
        if (auto why = policy_.check(tx); !why.empty()) return why;
      } catch (const std::exception& e) {
        return e.what();
      }
      reserved_presigs_.insert(op.presig);
      return "";
    }
  }
  prep_busy_ = true;
  return "";
}

void Node::release(const Op& op) {
  std::lock_guard<std::mutex> g(mu_);
  lk_release_locked(op);
}

void Node::lk_release_locked(const Op& op) {
  if (op.kind == OpKind::Review) return;
  if (op.kind == OpKind::Sign)
    reserved_presigs_.erase(op.presig);
  else
    prep_busy_ = false;
  cv_.notify_all();
}

OpResult Node::coordinate(Op op, const Emit& emit) {
  OpResult res;
  if (!mesh_->all_connected()) {
    res.error = "not all parties are connected";
    return res;
  }
  if (auto why = check_and_reserve(op, true); !why.empty()) {
    res.error = "node " + std::to_string(me_) + " (this node): " + why;
    return res;
  }
  {
    std::lock_guard<std::mutex> g(mu_);
    pending_[op.sid] = Pending{};
  }
  Bytes body{uint8_t(CtrlType::Propose)};
  const Bytes enc = op.encode();
  body.insert(body.end(), enc.begin(), enc.end());
  broadcast(FrameKind::Ctrl, op.sid, body);
  std::string why;
  {
    std::unique_lock<std::mutex> lk(mu_);
    auto& p = pending_[op.sid];
    const bool done = cv_.wait_for(lk, std::chrono::seconds(approval_timeout_ + 30), [&] {
      return !p.rejected.empty() || p.accepted.size() == n_ - 1;
    });
    why = !p.rejected.empty() ? p.rejected : done ? "" : "timed out waiting for the other parties to approve";
    pending_.erase(op.sid);
  }
  if (!why.empty()) {
    broadcast(FrameKind::Ctrl, op.sid, Bytes{uint8_t(CtrlType::Cancel)});
    release(op);
    res.error = why;
    return res;
  }
  if (op.kind == OpKind::Review) {  // nothing to run: clear the proposals
    broadcast(FrameKind::Ctrl, op.sid, Bytes{uint8_t(CtrlType::Cancel)});
    res.ok = true;
    return res;
  }
  if (emit && op.kind == OpKind::Sign) emit("all parties accepted the attempt");
  broadcast(FrameKind::Ctrl, op.sid, Bytes{uint8_t(CtrlType::Start)});
  return execute(op);
}

OpResult Node::execute(const Op& op) {
  OpResult res;
  const std::string tag = std::string(op_name(op.kind)) + " " + short_id(op.sid);
  const auto t0 = Clock::now();
  const uint64_t sent0 = mesh_->bytes_sent();
  auto sent = [&] {
    char b[48];
    std::snprintf(b, sizeof b, "%.0f MB sent", double(mesh_->bytes_sent() - sent0) / 1e6);
    return std::string(b);
  };
  log(tag + ": started (coordinator node " + std::to_string(op.coordinator) + ")");
  {
    std::lock_guard<std::mutex> g(mu_);
    running_.insert(op.sid);
  }
  std::shared_ptr<ot::OtSetup> setup;
  try {
    switch (op.kind) {
      case OpKind::Setup: {
        pre::SetupProtocol sp(n_, me_, {mldsa::Q, tmldsa::tparams(level_).p});
        run_protocol(*mesh_, router_, op.sid, 0, sp);
        auto s = sp.setup();
        s->cot_mode = cot_;
        save_setup(*s);
        std::lock_guard<std::mutex> g(mu_);
        if (key_) {
          // A key share is bound to the old setup's MAC keys: it cannot be used any more.
          std::filesystem::rename(file("key.bin"), file("key.bin.orphaned"));
          key_.reset();
          presigs_.clear();
        }
        setup_ = s;
        break;
      }
      case OpKind::Keygen:
      case OpKind::Presign: {
        std::shared_ptr<const tmldsa::KeyShare> key;
        {
          std::lock_guard<std::mutex> g(mu_);
          setup = setup_;
          key = key_;
        }
        pre::PreprocessProtocol pp(setup, op.req);
        try {
          run_protocol(*mesh_, router_, op.sid, 0, pp);
        } catch (...) {
          save_setup(*setup);  // records the retired state
          throw;
        }
        save_setup(*setup);  // stream counters advanced: never reuse an old copy
        log(tag + ": preprocessing done in " + secs(t0) + ", " + std::to_string(pp.rounds()) + " rounds, " + sent());
        if (op.kind == OpKind::Keygen) {
          tmldsa::KeyGenProtocol kg(level_, pp.result());
          run_protocol(*mesh_, router_, op.sid, 1, kg);
          auto k = kg.key_share();
          save_key(*k);
          std::lock_guard<std::mutex> g(mu_);
          key_ = k;
          log(tag + ": key share stored; public key id " + hex(k->key_id()).substr(0, 16));
        } else {
          tmldsa::PresignProtocol pr(key, pp.result());
          run_protocol(*mesh_, router_, op.sid, 1, pr);
          auto ps = pr.take_presignature();
          std::lock_guard<std::mutex> g(mu_);
          presigs_[op.sid] = std::move(ps);
        }
        break;
      }
      case OpKind::Review:
        break;
      case OpKind::Sign: {
        std::unique_ptr<tmldsa::Presignature> ps;
        std::shared_ptr<const tmldsa::KeyShare> key;
        {
          std::lock_guard<std::mutex> g(mu_);
          auto it = presigs_.find(op.presig);
          if (it == presigs_.end()) throw std::runtime_error("presignature vanished");
          ps = std::move(it->second);
          presigs_.erase(it);  // single use, whatever happens next
          key = key_;
        }
        const Tx tx = Tx::parse_canonical(op.tx);
        tmldsa::SignOnlineProtocol so(key, std::move(ps), op.tx);
        run_protocol(*mesh_, router_, op.sid, 0, so);
        if (so.outcome() == tmldsa::AttemptOutcome::Signed) {
          res.signed_ok = true;
          res.signature = so.signature();
          write_file_atomic(file("signed/" + tx.id() + ".msg"), op.tx);
          write_file_atomic(file("signed/" + tx.id() + ".sig"), res.signature);
          log(tag + ": SIGNED " + tx.describe());
        } else {
          log(tag + ": attempt rejected by the ML-DSA bounds (normal); presignature discarded");
        }
        break;
      }
    }
    res.ok = true;
    log(tag + ": finished in " + secs(t0) + ", " + sent() + " (by this party, while it ran)");
  } catch (const std::exception& e) {
    res.error = e.what();
    log(tag + ": FAILED after " + secs(t0) + ": " + res.error);
    broadcast(FrameKind::Abort, op.sid, Bytes(res.error.begin(), res.error.end()));
    if (setup && setup->retired) log("the setup is retired after a failed preprocessing run: run setup and keygen again");
  }
  {
    std::lock_guard<std::mutex> g(mu_);
    running_.erase(op.sid);
  }
  release(op);  // also wakes proposals waiting on this session
  router_.close(op.sid);
  return res;
}

// ---------------------------------------------------------- local operator

pre::Request Node::request_for(OpKind k) {
  static std::mutex size_mu;
  std::lock_guard<std::mutex> g(size_mu);
  {
    std::lock_guard<std::mutex> g2(mu_);
    if (sized_.count(k)) return sized_[k];
  }
  // Dry run against a local dealer, only to count what the protocols consume.
  auto d = tmldsa::make_dealer(level_, n_);
  std::vector<std::shared_ptr<pre::UsageRecorder>> rec;
  std::vector<std::unique_ptr<tmldsa::KeyGenProtocol>> kg;
  std::vector<Protocol*> ps;
  for (uint32_t i = 0; i < n_; ++i) {
    rec.push_back(std::make_shared<pre::UsageRecorder>(d->endpoint(i)));
    kg.push_back(std::make_unique<tmldsa::KeyGenProtocol>(level_, rec.back()));
    ps.push_back(kg.back().get());
  }
  run_local(ps);
  const pre::Request kreq = rec[0]->request(1.6);
  std::vector<std::unique_ptr<tmldsa::PresignProtocol>> pr;
  ps.clear();
  for (uint32_t i = 0; i < n_; ++i) {
    rec[i]->reset();
    pr.push_back(std::make_unique<tmldsa::PresignProtocol>(kg[i]->key_share(), rec[i]));
    ps.push_back(pr.back().get());
  }
  run_local(ps);
  const pre::Request preq = rec[0]->request(1.6);
  std::lock_guard<std::mutex> g2(mu_);
  sized_[OpKind::Keygen] = kreq;
  sized_[OpKind::Presign] = preq;
  return sized_[k];
}

OpResult Node::run_presign(const Emit& emit) {
  Op op;
  op.kind = OpKind::Presign;
  op.sid = random_bytes(kSidLen);
  op.coordinator = me_;
  op.level = uint8_t(level_);
  op.cot = uint8_t(cot_);
  {
    std::lock_guard<std::mutex> g(mu_);
    if (!key_) {
      OpResult r;
      r.error = "no key share yet (run keygen)";
      return r;
    }
    op.key_id = key_->key_id();
  }
  op.req = request_for(OpKind::Presign);
  const auto t0 = Clock::now();
  if (emit) emit("presign " + short_id(op.sid) + ": preprocessing + presign with all parties (takes a while)");
  OpResult r = coordinate(op, emit);
  if (emit) emit("presign " + short_id(op.sid) + (r.ok ? ": ready after " + secs(t0) : ": failed: " + r.error));
  return r;
}

void Node::cmd_sign(const std::string& hex_json, const Emit& emit) {
  const Bytes raw = unhex(hex_json);
  const Tx tx = Tx::parse_json(std::string(raw.begin(), raw.end()));
  if (auto why = policy_.check(tx); !why.empty()) {
    emit("ERR refused by this node's own policy: " + why);
    return;
  }
  emit("transaction " + tx.describe());
  {
    Op rv;
    rv.kind = OpKind::Review;
    rv.sid = random_bytes(kSidLen);
    rv.coordinator = me_;
    rv.level = uint8_t(level_);
    rv.tx = tx.canonical();
    emit("asking every party to review it (policy" + std::string(" or operator approval)"));
    OpResult r = coordinate(rv, emit);
    if (!r.ok) return emit("ERR not approved: " + r.error);
    emit("approved by all " + std::to_string(n_) + " parties");
  }
  Bytes key_id;
  {
    std::lock_guard<std::mutex> g(mu_);
    if (!key_) {
      emit("ERR no key share yet (run keygen)");
      return;
    }
    key_id = key_->key_id();
  }
  const auto t0 = Clock::now();
  int attempts = 0;
  for (int waits = 0; attempts < 40 && waits < 200;) {
    Bytes pid;
    {
      std::lock_guard<std::mutex> g(mu_);
      for (auto& [id, ps] : presigs_)
        if (!reserved_presigs_.count(id)) {
          pid = id;
          break;
        }
    }
    if (pid.empty()) {
      OpResult r = run_presign(emit);
      if (!r.ok) {
        if (r.error.find("busy") == std::string::npos) {
          emit("ERR " + r.error);
          return;
        }
        ++waits;
        std::this_thread::sleep_for(std::chrono::seconds(3));  // another presign is running: wait for it
      }
      continue;
    }
    Op op;
    op.kind = OpKind::Sign;
    op.sid = random_bytes(kSidLen);
    op.coordinator = me_;
    op.level = uint8_t(level_);
    op.key_id = key_id;
    op.presig = pid;
    op.tx = tx.canonical();
    ++attempts;
    emit("attempt " + std::to_string(attempts) + ": signing with presignature " + short_id(pid));
    OpResult r = coordinate(op, emit);
    if (!r.ok) {
      if (r.error.find("unknown presignature") != std::string::npos) {
        std::lock_guard<std::mutex> g(mu_);
        if (!reserved_presigs_.count(pid)) presigs_.erase(pid);  // another party lost it (e.g. restarted)
        emit("presignature " + short_id(pid) + " is not held by every party; dropped");
        --attempts;
        ++waits;
        continue;
      }
      emit("ERR " + r.error);
      return;
    }
    if (r.signed_ok) {
      emit("signed after " + std::to_string(attempts) + " attempt(s), " + secs(t0));
      emit("message:   " + file("signed/" + tx.id() + ".msg"));
      emit("signature: " + file("signed/" + tx.id() + ".sig"));
      emit("OK " + hex(r.signature).substr(0, 32) + "...");
      return;
    }
    emit("attempt " + std::to_string(attempts) + ": rejected by the ML-DSA bounds (expected for most attempts); retrying");
  }
  emit("ERR gave up after " + std::to_string(attempts) + " attempts");
}

std::string Node::status() {
  std::string s;
  std::lock_guard<std::mutex> g(mu_);
  s += "party " + std::to_string(me_) + " of " + std::to_string(n_) + ", ML-DSA-" + std::to_string(int(level_)) +
       ", OT " + (cot_ == ot::CotMode::Silent ? "silent" : "iknp") + ", approval " + (manual_ ? "manual" : "auto") +
       "\n";
  s += "peers:";
  for (uint32_t j : mesh_->peers()) s += " " + std::to_string(j) + (mesh_->connected(j) ? "(up)" : "(down)");
  s += "\nsetup: " + std::string(!setup_ ? "none" : setup_->retired ? "RETIRED (run setup and keygen again)" : "ready");
  s += "\nkey: " + (key_ ? "public key id " + hex(key_->key_id()).substr(0, 16) + ", " + file("pubkey.der") : "none");
  s += "\npresignatures ready: " + std::to_string(presigs_.size() - reserved_presigs_.size()) +
       (prep_busy_ ? " (preprocessing running)" : "");
  for (auto& [sid, p] : proposals_)
    if (!p.accepted) s += "\nwaiting for approval: " + short_id(sid) + " " + Tx::parse_canonical(p.op.tx).describe();
  return s;
}

void Node::command(const std::string& line, const Emit& emit) {
  const auto args = split(line, ' ');
  if (args.empty()) return emit("ERR empty command");
  const std::string& c = args[0];
  auto basic = [&](OpKind k) {
    Op op;
    op.kind = k;
    op.sid = random_bytes(kSidLen);
    op.coordinator = me_;
    op.level = uint8_t(level_);
    op.cot = uint8_t(cot_);
    if (k == OpKind::Keygen) op.req = request_for(k);
    const auto t0 = Clock::now();
    emit(std::string(op_name(k)) + " " + short_id(op.sid) + ": running with all parties");
    OpResult r = coordinate(op, emit);
    if (!r.ok) return emit("ERR " + r.error);
    if (k == OpKind::Keygen) {
      std::lock_guard<std::mutex> g(mu_);
      emit("public key: " + file("pubkey.der") + " (id " + hex(key_->key_id()).substr(0, 16) + ")");
    }
    emit("OK " + std::string(op_name(k)) + " done in " + secs(t0));
  };
  if (c == "status") {
    for (const auto& l : split(status(), '\n')) emit(l);
    emit("OK");
  } else if (c == "setup") {
    basic(OpKind::Setup);
  } else if (c == "keygen") {
    basic(OpKind::Keygen);
  } else if (c == "presign") {
    const int count = args.size() > 1 ? std::stoi(args[1]) : 1;
    for (int i = 0; i < count; ++i) {
      OpResult r = run_presign(emit);
      if (!r.ok) return emit("ERR " + r.error);
    }
    emit("OK");
  } else if (c == "sign" && args.size() == 2) {
    cmd_sign(args[1], emit);
  } else if ((c == "approve" || c == "deny") && args.size() == 2) {
    Op op;
    bool found = false;
    {
      std::lock_guard<std::mutex> g(mu_);
      for (auto& [sid, p] : proposals_)
        if (!p.accepted && short_id(sid) == args[1]) {
          op = p.op;
          found = true;
        }
    }
    if (!found) return emit("ERR no pending request " + args[1]);
    const Tx tx = Tx::parse_canonical(op.tx);
    std::string why = c == "deny" ? "denied by the operator of node " + std::to_string(me_) : check_and_reserve(op, false);
    {
      std::lock_guard<std::mutex> g(mu_);
      auto it = proposals_.find(op.sid);
      if (it == proposals_.end()) {
        if (why.empty()) reserved_presigs_.erase(op.presig);  // undo the reservation just made
        return emit("ERR the request expired");
      }
      if (why.empty()) {
        it->second.accepted = true;
        it->second.at = Clock::now();
        approved_[tx.id()] = Clock::now() + std::chrono::minutes(10);
      } else {
        proposals_.erase(it);
      }
    }
    if (why.empty()) {
      send_ctrl(op.coordinator, op.sid, CtrlType::Accept);
      log("operator approved " + tx.describe() + " (valid for further attempts for 10 minutes)");
      emit("OK approved");
    } else {
      std::string r = "node " + std::to_string(me_) + ": " + why;
      send_ctrl(op.coordinator, op.sid, CtrlType::Reject, Bytes(r.begin(), r.end()));
      log("operator " + std::string(c == "deny" ? "denied " : "could not approve ") + tx.describe());
      emit(c == "deny" ? "OK denied" : "ERR " + why);
    }
  } else {
    emit("ERR unknown command (status | setup | keygen | presign [n] | sign <hex> | approve <id> | deny <id>)");
  }
}

void Node::handle_client(int fd) {
  std::string line;
  char ch;
  while (line.size() < (8u << 20) && read(fd, &ch, 1) == 1 && ch != '\n') line += ch;
  auto emit = [fd](const std::string& s) {
    const std::string out = s + "\n";
    (void)!write(fd, out.data(), out.size());
  };
  try {
    command(trim(line), emit);
  } catch (const std::exception& e) {
    emit(std::string("ERR ") + e.what());
  }
  close(fd);
}

void Node::control_loop() {
  addrinfo hints{}, *res = nullptr;
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo(control_.host.c_str(), std::to_string(control_.port).c_str(), &hints, &res) != 0 || !res)
    throw std::runtime_error("cannot resolve control address");
  int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  if (fd < 0 || bind(fd, res->ai_addr, res->ai_addrlen) != 0 || listen(fd, 8) != 0)
    throw std::runtime_error("cannot listen on control address " + control_.str() + ": " + std::strerror(errno));
  freeaddrinfo(res);
  log("control port " + control_.str());
  for (;;) {
    int c = accept(fd, nullptr, nullptr);
    if (c >= 0) std::thread([this, c] { handle_client(c); }).detach();
  }
}

void Node::auto_presign_loop() {
  for (;;) {
    std::this_thread::sleep_for(std::chrono::seconds(3));
    bool want;
    {
      std::lock_guard<std::mutex> g(mu_);
      want = key_ && setup_ && !setup_->retired && !prep_busy_ && presigs_.size() < auto_presign_;
    }
    if (!want || !mesh_->all_connected()) continue;
    OpResult r = run_presign([](const std::string& s) { log("auto-presign: " + s); });
    if (!r.ok) std::this_thread::sleep_for(std::chrono::seconds(10));
  }
}

void Node::janitor_loop() {
  for (;;) {
    std::this_thread::sleep_for(std::chrono::seconds(5));
    std::lock_guard<std::mutex> g(mu_);
    const auto now = Clock::now();
    for (auto it = proposals_.begin(); it != proposals_.end();) {
      const auto age = std::chrono::duration_cast<std::chrono::seconds>(now - it->second.at).count();
      if (it->second.accepted ? age > approval_timeout_ + 120 : age > approval_timeout_ + 60) {
        if (it->second.accepted) {  // never started: free what it held
          if (it->second.op.kind == OpKind::Sign)
            reserved_presigs_.erase(it->second.op.presig);
          else if (it->second.op.kind != OpKind::Review)
            prep_busy_ = false;
        }
        it = proposals_.erase(it);
      } else {
        ++it;
      }
    }
    for (auto it = approved_.begin(); it != approved_.end();) it = it->second < now ? approved_.erase(it) : std::next(it);
    for (auto it = cancelled_.begin(); it != cancelled_.end();)
      it = now - it->second > std::chrono::minutes(30) ? cancelled_.erase(it) : std::next(it);
  }
}

void Node::run() {
  mesh_->start();
  {
    std::lock_guard<std::mutex> g(mu_);
    log("party " + std::to_string(me_) + " of " + std::to_string(n_) + " up; setup " +
        (!setup_ ? "none" : setup_->retired ? "RETIRED" : "ready") + ", key " +
        (key_ ? hex(key_->key_id()).substr(0, 16) : "none") + ", data in " + data_);
  }
  std::thread([this] { janitor_loop(); }).detach();
  if (auto_presign_) std::thread([this] { auto_presign_loop(); }).detach();
  control_loop();
}

}  // namespace mvp
