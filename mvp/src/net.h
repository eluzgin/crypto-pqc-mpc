// Party-to-party transport: a full mesh of mutually authenticated TLS 1.3
// connections.
//
//  * Key exchange: a post-quantum or hybrid group (default X25519MLKEM768,
//    i.e. X25519 + ML-KEM-768); classical-only groups are not offered.
//  * Authentication: certificates with ML-DSA keys (FIPS 204) from a CA that
//    all parties trust; the handshake signature algorithms are ML-DSA only.
//    A peer is identified by its certificate's common name, pqmpc-node-<id>.
//  * Each pair has one connection: the party with the higher id dials.
//
// Frames: u32 length | u8 kind | 16-byte session id | u8 stage | body.
#pragma once

#include <atomic>
#include <condition_variable>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <thread>

#include "util.h"

namespace mvp {

constexpr size_t kSidLen = 16;
enum class FrameKind : uint8_t { Ctrl = 1, Mpc = 2, Abort = 3 };

struct Frame {
  FrameKind kind = FrameKind::Ctrl;
  Bytes sid;  // kSidLen bytes
  uint8_t stage = 0;
  Bytes body;
};

struct PeerInfo {
  uint32_t id;
  Addr addr;
};

struct TlsConfig {
  std::string ca, cert, key;
  std::string groups = "X25519MLKEM768";
  std::string sigalgs = "mldsa65:mldsa87:mldsa44";
};

std::string peer_name(uint32_t id);  // "pqmpc-node-<id>"

class Mesh {
 public:
  using Handler = std::function<void(uint32_t from, Frame&&)>;
  Mesh(uint32_t me, Addr listen, std::vector<PeerInfo> peers, TlsConfig tls, Handler on_frame);
  ~Mesh();
  void start();
  // Queues a frame; throws std::runtime_error if the peer is not connected.
  void send(uint32_t to, FrameKind kind, const Bytes& sid, uint8_t stage, Bytes body);
  bool connected(uint32_t peer) const;
  bool all_connected() const;
  std::vector<uint32_t> peers() const;
  uint64_t bytes_sent() const { return sent_.load(); }  // frame bytes queued, all peers

 private:
  struct Conn;
  void accept_loop();
  void dial_loop(PeerInfo p);
  void handshake_accepted(int fd);
  void attach(uint32_t peer, int fd, void* ssl);
  void io_loop(std::shared_ptr<Conn> c);

  uint32_t me_;
  Addr listen_;
  std::vector<PeerInfo> peers_;
  TlsConfig tls_;
  Handler on_frame_;
  void* ctx_ = nullptr;  // SSL_CTX
  int listen_fd_ = -1;
  std::atomic<bool> running_{false};
  std::atomic<uint64_t> sent_{0};
  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::map<uint32_t, std::shared_ptr<Conn>> conns_;
  std::vector<std::thread> threads_;
};

}  // namespace mvp
