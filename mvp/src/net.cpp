#include "net.h"

#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstring>
#include <deque>

namespace mvp {

namespace {
constexpr uint32_t kMaxFrame = 1u << 30;  // 1 GiB

std::string ssl_errors() {
  std::string s;
  unsigned long e;
  char buf[256];
  while ((e = ERR_get_error()) != 0) {
    ERR_error_string_n(e, buf, sizeof buf);
    if (!s.empty()) s += "; ";
    s += buf;
  }
  return s.empty() ? "unknown TLS error" : s;
}

void set_timeouts(int fd, int seconds) {
  timeval tv{seconds, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

int tcp_connect(const Addr& a) {
  addrinfo hints{}, *res = nullptr;
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo(a.host.c_str(), std::to_string(a.port).c_str(), &hints, &res) != 0) return -1;
  int fd = -1;
  for (addrinfo* r = res; r; r = r->ai_next) {
    fd = socket(r->ai_family, r->ai_socktype, r->ai_protocol);
    if (fd < 0) continue;
    if (connect(fd, r->ai_addr, r->ai_addrlen) == 0) break;
    close(fd);
    fd = -1;
  }
  freeaddrinfo(res);
  if (fd >= 0) {
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  }
  return fd;
}

std::string common_name(SSL* ssl) {
  X509* c = SSL_get1_peer_certificate(ssl);
  if (!c) return "";
  char buf[256] = {};
  X509_NAME_get_text_by_NID(X509_get_subject_name(c), NID_commonName, buf, sizeof buf - 1);
  X509_free(c);
  return buf;
}

std::string group_name(SSL* ssl) {
  const char* g = SSL_get0_group_name(ssl);
  return g ? g : "?";
}
}  // namespace

std::string peer_name(uint32_t id) { return "pqmpc-node-" + std::to_string(id); }

struct Mesh::Conn {
  uint32_t peer = 0;
  int fd = -1;
  SSL* ssl = nullptr;
  int wake[2] = {-1, -1};
  std::mutex mu;
  std::deque<Bytes> outq;
  size_t out_off = 0;
  std::atomic<bool> alive{true};
  ~Conn() {
    if (ssl) SSL_free(ssl);
    if (fd >= 0) close(fd);
    if (wake[0] >= 0) close(wake[0]);
    if (wake[1] >= 0) close(wake[1]);
  }
  void poke() {
    const char b = 1;
    (void)!write(wake[1], &b, 1);
  }
};

Mesh::Mesh(uint32_t me, Addr listen, std::vector<PeerInfo> peers, TlsConfig tls, Handler on_frame)
    : me_(me), listen_(std::move(listen)), peers_(std::move(peers)), tls_(std::move(tls)), on_frame_(std::move(on_frame)) {
  SSL_CTX* ctx = SSL_CTX_new(TLS_method());
  if (!ctx) throw std::runtime_error("TLS: " + ssl_errors());
  ctx_ = ctx;
  auto need = [&](int ok, const std::string& what) {
    if (ok != 1) throw std::runtime_error("TLS " + what + ": " + ssl_errors());
  };
  need(SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION), "min version");
  need(SSL_CTX_use_certificate_chain_file(ctx, tls_.cert.c_str()), "certificate " + tls_.cert);
  need(SSL_CTX_use_PrivateKey_file(ctx, tls_.key.c_str(), SSL_FILETYPE_PEM), "private key " + tls_.key);
  need(SSL_CTX_check_private_key(ctx), "key/certificate mismatch");
  need(SSL_CTX_load_verify_locations(ctx, tls_.ca.c_str(), nullptr), "CA " + tls_.ca);
  need(SSL_CTX_set1_groups_list(ctx, tls_.groups.c_str()), "groups '" + tls_.groups + "'");
  need(SSL_CTX_set1_sigalgs_list(ctx, tls_.sigalgs.c_str()), "signature algorithms '" + tls_.sigalgs + "'");
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
  SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
}

Mesh::~Mesh() {
  running_ = false;
  if (listen_fd_ >= 0) {
    shutdown(listen_fd_, SHUT_RDWR);
    close(listen_fd_);
  }
  {
    std::lock_guard<std::mutex> g(mu_);
    for (auto& [id, c] : conns_) {
      c->alive = false;
      c->poke();
    }
  }
  cv_.notify_all();
  for (auto& t : threads_)
    if (t.joinable()) t.detach();
  if (ctx_) SSL_CTX_free(static_cast<SSL_CTX*>(ctx_));
}

void Mesh::start() {
  addrinfo hints{}, *res = nullptr;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = AI_PASSIVE;
  const char* host = listen_.host.empty() || listen_.host == "*" ? nullptr : listen_.host.c_str();
  if (getaddrinfo(host, std::to_string(listen_.port).c_str(), &hints, &res) != 0 || !res)
    throw std::runtime_error("cannot resolve listen address " + listen_.str());
  listen_fd_ = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
  int one = 1;
  setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  if (listen_fd_ < 0 || bind(listen_fd_, res->ai_addr, res->ai_addrlen) != 0 || listen(listen_fd_, 16) != 0) {
    freeaddrinfo(res);
    throw std::runtime_error("cannot listen on " + listen_.str() + ": " + std::strerror(errno));
  }
  freeaddrinfo(res);
  running_ = true;
  threads_.emplace_back([this] { accept_loop(); });
  for (auto& p : peers_)
    if (p.id < me_) threads_.emplace_back([this, p] { dial_loop(p); });
}

void Mesh::accept_loop() {
  while (running_) {
    int fd = accept(listen_fd_, nullptr, nullptr);
    if (fd < 0) {
      if (!running_) return;
      continue;
    }
    std::thread([this, fd] { handshake_accepted(fd); }).detach();
  }
}

void Mesh::handshake_accepted(int fd) {
  set_timeouts(fd, 15);
  int one = 1;
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  SSL* ssl = SSL_new(static_cast<SSL_CTX*>(ctx_));
  SSL_set_fd(ssl, fd);
  if (SSL_accept(ssl) != 1) {
    log("TLS handshake from incoming connection failed: " + ssl_errors());
    SSL_free(ssl);
    close(fd);
    return;
  }
  const std::string cn = common_name(ssl);
  uint32_t id = UINT32_MAX;
  for (auto& p : peers_)
    if (cn == peer_name(p.id) && p.id > me_) id = p.id;
  if (id == UINT32_MAX) {
    log("rejected connection from '" + cn + "': not a peer that dials this node");
    SSL_free(ssl);
    close(fd);
    return;
  }
  attach(id, fd, ssl);
}

void Mesh::dial_loop(PeerInfo p) {
  while (running_) {
    if (connected(p.id)) {
      std::unique_lock<std::mutex> lk(mu_);
      cv_.wait_for(lk, std::chrono::seconds(1));
      continue;
    }
    int fd = tcp_connect(p.addr);
    if (fd < 0) {
      std::this_thread::sleep_for(std::chrono::seconds(1));
      continue;
    }
    set_timeouts(fd, 15);
    SSL* ssl = SSL_new(static_cast<SSL_CTX*>(ctx_));
    SSL_set_fd(ssl, fd);
    SSL_set_tlsext_host_name(ssl, peer_name(p.id).c_str());
    if (SSL_connect(ssl) != 1) {
      log("TLS handshake with node " + std::to_string(p.id) + " failed: " + ssl_errors());
      SSL_free(ssl);
      close(fd);
      std::this_thread::sleep_for(std::chrono::seconds(2));
      continue;
    }
    const std::string cn = common_name(ssl);
    if (cn != peer_name(p.id)) {
      log("node " + std::to_string(p.id) + " at " + p.addr.str() + " presented certificate '" + cn + "': refused");
      SSL_free(ssl);
      close(fd);
      std::this_thread::sleep_for(std::chrono::seconds(2));
      continue;
    }
    attach(p.id, fd, ssl);
  }
}

void Mesh::attach(uint32_t peer, int fd, void* ssl_) {
  SSL* ssl = static_cast<SSL*>(ssl_);
  auto c = std::make_shared<Conn>();
  c->peer = peer;
  c->fd = fd;
  c->ssl = ssl;
  if (pipe(c->wake) != 0) throw std::runtime_error("pipe failed");
  fcntl(c->wake[0], F_SETFL, O_NONBLOCK);
  fcntl(c->wake[1], F_SETFL, O_NONBLOCK);
  fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
  log("connected to node " + std::to_string(peer) + " (TLS 1.3, " + group_name(ssl) + ", peer " + common_name(ssl) + ")");
  {
    std::lock_guard<std::mutex> g(mu_);
    if (auto it = conns_.find(peer); it != conns_.end()) {
      it->second->alive = false;
      it->second->poke();
    }
    conns_[peer] = c;
  }
  std::thread([this, c] { io_loop(c); }).detach();
}

void Mesh::io_loop(std::shared_ptr<Conn> c) {
  std::vector<uint8_t> buf(1 << 18);
  uint8_t hdr[4];
  size_t hdr_got = 0;
  Bytes body;
  size_t body_got = 0;
  bool in_body = false, read_wants_write = false, write_wants_read = false;
  std::string why;

  auto feed = [&](const uint8_t* p, size_t n) {
    while (n) {
      if (!in_body) {
        const size_t k = std::min(n, 4 - hdr_got);
        std::memcpy(hdr + hdr_got, p, k);
        hdr_got += k, p += k, n -= k;
        if (hdr_got == 4) {
          uint32_t len;
          std::memcpy(&len, hdr, 4);
          if (len < 1 + kSidLen + 1 || len > kMaxFrame) throw std::runtime_error("bad frame length");
          body.assign(len, 0);
          body_got = 0;
          in_body = true;
        }
      } else {
        const size_t k = std::min(n, body.size() - body_got);
        std::memcpy(body.data() + body_got, p, k);
        body_got += k, p += k, n -= k;
        if (body_got == body.size()) {
          Frame f;
          f.kind = FrameKind(body[0]);
          f.sid.assign(body.begin() + 1, body.begin() + 1 + kSidLen);
          f.stage = body[1 + kSidLen];
          f.body.assign(body.begin() + 2 + kSidLen, body.end());
          body = Bytes();
          in_body = false;
          hdr_got = 0;
          on_frame_(c->peer, std::move(f));
        }
      }
    }
  };

  try {
    while (c->alive && running_) {
      bool have_out;
      {
        std::lock_guard<std::mutex> g(c->mu);
        have_out = !c->outq.empty();
      }
      pollfd pf[2] = {{c->fd, short(POLLIN | ((have_out && !write_wants_read) || read_wants_write ? POLLOUT : 0)), 0},
                      {c->wake[0], POLLIN, 0}};
      poll(pf, 2, 1000);
      if (pf[1].revents & POLLIN) {
        char tmp[64];
        while (read(c->wake[0], tmp, sizeof tmp) > 0) {
        }
      }
      if (!c->alive) break;
      // Read everything available.
      read_wants_write = false;
      for (;;) {
        size_t got = 0;
        if (SSL_read_ex(c->ssl, buf.data(), buf.size(), &got) == 1) {
          write_wants_read = false;
          feed(buf.data(), got);
          continue;
        }
        const int e = SSL_get_error(c->ssl, 0);
        if (e == SSL_ERROR_WANT_READ) break;
        if (e == SSL_ERROR_WANT_WRITE) {
          read_wants_write = true;
          break;
        }
        throw std::runtime_error(e == SSL_ERROR_ZERO_RETURN ? "closed by peer" : "read: " + ssl_errors());
      }
      // Write what is queued.
      for (;;) {
        const uint8_t* p;
        size_t left;
        {
          std::lock_guard<std::mutex> g(c->mu);
          if (c->outq.empty()) break;
          p = c->outq.front().data() + c->out_off;
          left = c->outq.front().size() - c->out_off;
        }
        size_t wrote = 0;
        if (SSL_write_ex(c->ssl, p, left, &wrote) == 1) {
          write_wants_read = false;
          std::lock_guard<std::mutex> g(c->mu);
          c->out_off += wrote;
          if (c->out_off == c->outq.front().size()) {
            c->outq.pop_front();
            c->out_off = 0;
          }
          continue;
        }
        const int e = SSL_get_error(c->ssl, 0);
        if (e == SSL_ERROR_WANT_WRITE) break;
        if (e == SSL_ERROR_WANT_READ) {
          write_wants_read = true;
          break;
        }
        throw std::runtime_error("write: " + ssl_errors());
      }
    }
    why = "closed";
  } catch (const std::exception& e) {
    why = e.what();
  }
  c->alive = false;
  {
    std::lock_guard<std::mutex> g(mu_);
    if (auto it = conns_.find(c->peer); it != conns_.end() && it->second == c) conns_.erase(it);
  }
  cv_.notify_all();
  if (running_) log("connection to node " + std::to_string(c->peer) + " lost: " + why);
}

void Mesh::send(uint32_t to, FrameKind kind, const Bytes& sid, uint8_t stage, Bytes body) {
  std::shared_ptr<Conn> c;
  {
    std::lock_guard<std::mutex> g(mu_);
    auto it = conns_.find(to);
    if (it == conns_.end() || !it->second->alive) throw std::runtime_error("node " + std::to_string(to) + " is not connected");
    c = it->second;
  }
  if (sid.size() != kSidLen) throw std::runtime_error("bad session id");
  const uint64_t len = 1 + kSidLen + 1 + body.size();
  if (len > kMaxFrame) throw std::runtime_error("frame too large");
  sent_ += 4 + len;
  Bytes h(4 + 1 + kSidLen + 1);
  const uint32_t l32 = uint32_t(len);
  std::memcpy(h.data(), &l32, 4);
  h[4] = uint8_t(kind);
  std::memcpy(h.data() + 5, sid.data(), kSidLen);
  h[5 + kSidLen] = stage;
  {
    std::lock_guard<std::mutex> g(c->mu);
    c->outq.push_back(std::move(h));
    if (!body.empty()) c->outq.push_back(std::move(body));
  }
  c->poke();
}

bool Mesh::connected(uint32_t peer) const {
  std::lock_guard<std::mutex> g(mu_);
  auto it = conns_.find(peer);
  return it != conns_.end() && it->second->alive;
}

bool Mesh::all_connected() const {
  for (auto& p : peers_)
    if (!connected(p.id)) return false;
  return true;
}

std::vector<uint32_t> Mesh::peers() const {
  std::vector<uint32_t> v;
  for (auto& p : peers_) v.push_back(p.id);
  return v;
}

}  // namespace mvp
