// Message-driven protocol engine.
//
// Like the Unbound library, the library never touches the network: a protocol
// instance consumes incoming messages and emits outgoing ones, and the caller
// moves them between parties over any authenticated, confidential channel
// (for post-quantum security: a PQ-TLS / ML-KEM based channel).
//
// Protocols are written as straight-line C++20 coroutines. Each call to
// `exchange()` is one communication round: the party sends some messages and
// waits for messages from a set of peers. All parties call `exchange()` the
// same number of times, so rounds are matched by index.
#pragma once

#include <coroutine>
#include <exception>
#include <map>
#include <optional>
#include <utility>

#include "pqc_mpc/common.h"

namespace pqc_mpc {

// ------------------------------------------------------------------ Task<T>

namespace detail {
struct FinalAwaiter {
  bool await_ready() const noexcept { return false; }
  template <class P>
  std::coroutine_handle<> await_suspend(std::coroutine_handle<P> h) noexcept {
    auto c = h.promise().continuation;
    return c ? c : std::noop_coroutine();
  }
  void await_resume() const noexcept {}
};
struct PromiseBase {
  std::coroutine_handle<> continuation;
  std::exception_ptr exc;
  std::suspend_always initial_suspend() const noexcept { return {}; }
  FinalAwaiter final_suspend() const noexcept { return {}; }
  void unhandled_exception() { exc = std::current_exception(); }
};
}  // namespace detail

template <class T = void>
class [[nodiscard]] Task {
 public:
  struct promise_type : detail::PromiseBase {
    std::optional<T> value;
    Task get_return_object() { return Task(std::coroutine_handle<promise_type>::from_promise(*this)); }
    template <class U>
    void return_value(U&& v) {
      value.emplace(std::forward<U>(v));
    }
  };
  using handle_type = std::coroutine_handle<promise_type>;

  Task(Task&& o) noexcept : h_(std::exchange(o.h_, {})) {}
  Task& operator=(Task&& o) noexcept {
    if (this != &o) {
      if (h_) h_.destroy();
      h_ = std::exchange(o.h_, {});
    }
    return *this;
  }
  Task(const Task&) = delete;
  ~Task() {
    if (h_) h_.destroy();
  }

  bool await_ready() const noexcept { return false; }
  std::coroutine_handle<> await_suspend(std::coroutine_handle<> c) noexcept {
    h_.promise().continuation = c;
    return h_;
  }
  T await_resume() {
    if (h_.promise().exc) std::rethrow_exception(h_.promise().exc);
    return std::move(*h_.promise().value);
  }
  handle_type handle() const { return h_; }

 private:
  explicit Task(handle_type h) : h_(h) {}
  handle_type h_;
};

template <>
class [[nodiscard]] Task<void> {
 public:
  struct promise_type : detail::PromiseBase {
    Task get_return_object() { return Task(std::coroutine_handle<promise_type>::from_promise(*this)); }
    void return_void() {}
  };
  using handle_type = std::coroutine_handle<promise_type>;

  Task(Task&& o) noexcept : h_(std::exchange(o.h_, {})) {}
  Task& operator=(Task&& o) noexcept {
    if (this != &o) {
      if (h_) h_.destroy();
      h_ = std::exchange(o.h_, {});
    }
    return *this;
  }
  Task(const Task&) = delete;
  ~Task() {
    if (h_) h_.destroy();
  }

  bool await_ready() const noexcept { return false; }
  std::coroutine_handle<> await_suspend(std::coroutine_handle<> c) noexcept {
    h_.promise().continuation = c;
    return h_;
  }
  void await_resume() {
    if (h_.promise().exc) std::rethrow_exception(h_.promise().exc);
  }
  handle_type handle() const { return h_; }

 private:
  explicit Task(handle_type h) : h_(h) {}
  handle_type h_;
};

// ------------------------------------------------------------------ Message

struct Message {
  uint32_t protocol = 0;  // protocol type code
  uint32_t from = 0, to = 0;
  uint32_t round = 0;
  Bytes payload;

  Bytes serialize() const;
  static Message deserialize(const Bytes& b);
};

using Outbox = std::vector<std::optional<Bytes>>;  // one optional payload per party

// ----------------------------------------------------------------- Protocol

class Protocol {
 public:
  Protocol(uint32_t n, uint32_t me, uint32_t type_code);
  virtual ~Protocol();
  Protocol(const Protocol&) = delete;
  Protocol& operator=(const Protocol&) = delete;

  // Runs the protocol until it needs input; returns the messages to deliver.
  std::vector<Message> start();
  // Feeds incoming messages (any order, any subset) and returns new outgoing
  // messages. Throws pqc_mpc::Error on failure (ErrorCode::Abort when a
  // consistency/MAC check detects a deviating party).
  std::vector<Message> step(const std::vector<Message>& incoming);
  bool finished() const { return done_; }
  uint32_t parties() const { return n_; }
  uint32_t party() const { return me_; }
  uint32_t type_code() const { return type_; }
  uint32_t rounds() const { return round_; }

  // ---- used inside protocol coroutines ----
  struct ExchangeAwaiter {
    Protocol* p;
    bool ready;
    bool await_ready() const noexcept { return ready; }
    void await_suspend(std::coroutine_handle<> h) noexcept { p->pending_ = h; }
    std::vector<Bytes> await_resume() { return std::move(p->received_); }
  };
  // Sends out[j] to each party j that has a value, then waits for one message
  // from every j with expect[j]. Returns the received payloads (indexed by sender).
  ExchangeAwaiter exchange(Outbox out, std::vector<bool> expect);

  std::vector<bool> everyone_else() const;
  std::vector<bool> only(uint32_t j) const;
  std::vector<bool> nobody() const { return std::vector<bool>(n_, false); }

 protected:
  virtual Task<void> body() = 0;

 private:
  void resume(std::coroutine_handle<> h);
  std::vector<Message> drain();

  uint32_t n_, me_, type_;
  std::optional<Task<void>> root_;
  std::coroutine_handle<> pending_;
  uint32_t round_ = 0;
  bool waiting_ = false;
  bool started_ = false;
  bool done_ = false;
  bool failed_ = false;
  std::vector<bool> expect_;
  std::map<std::pair<uint32_t, uint32_t>, Bytes> inbox_;  // (round, from) -> payload
  std::vector<Bytes> received_;
  std::vector<Message> outbox_;
};

// Converts per-party writers into an Outbox for the parties in `to`.
Outbox make_outbox(std::vector<Writer>& w, const std::vector<bool>& to);

// Runs a set of local protocol instances (one per party) to completion,
// routing messages in memory. Intended for tests, demos and single-host use.
// Returns the total number of payload bytes exchanged.
uint64_t run_local(const std::vector<Protocol*>& parties);

}  // namespace pqc_mpc
