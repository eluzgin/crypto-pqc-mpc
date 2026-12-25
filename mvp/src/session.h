// Runs library protocols over the mesh. Every operation is one session (a
// random 16-byte id); a session runs one or more protocols in sequence, each
// as a numbered stage, and messages are routed by (session, stage).
#pragma once

#include <condition_variable>
#include <deque>
#include <set>

#include "net.h"
#include "pqc_mpc/protocol.h"

namespace mvp {

class Router {
 public:
  explicit Router(uint32_t me) : me_(me) {}
  // A protocol message from an authenticated peer; the message's sender field
  // must match the connection it came on.
  void deliver(uint32_t from, const Bytes& sid, uint8_t stage, const Bytes& body);
  // A peer gave up on the session: waiting stages fail with the reason.
  void abort(const Bytes& sid, const std::string& why);
  // Waits until at least one message for (sid, stage) is queued, returns all of
  // them. Throws std::runtime_error on abort or after timeout_s seconds idle.
  std::vector<pqc_mpc::Message> wait(const Bytes& sid, uint8_t stage, int timeout_s);
  void close(const Bytes& sid);  // drops queued and late messages

 private:
  struct Box {
    std::map<uint8_t, std::deque<pqc_mpc::Message>> q;
    std::string aborted;
  };
  uint32_t me_;
  std::mutex mu_;
  std::condition_variable cv_;
  std::map<Bytes, Box> boxes_;
  std::set<Bytes> closed_;
};

// Drives one protocol instance to completion as stage `stage` of session `sid`.
void run_protocol(Mesh& mesh, Router& router, const Bytes& sid, uint8_t stage, pqc_mpc::Protocol& p,
                  int timeout_s = 900);

}  // namespace mvp
