// crypto-pqc_mpc: post-quantum MPC library.
// Common types, errors and binary serialization helpers.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#if !defined(__BYTE_ORDER__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "crypto-pqc_mpc currently requires a little-endian target"
#endif

namespace pqc_mpc {

using Bytes = std::vector<uint8_t>;

enum class ErrorCode : int {
  BadArg = 1,  // invalid argument supplied by the caller
  Format = 2,  // malformed serialized data or message
  Crypto = 3,  // cryptographic failure (e.g. signature did not verify)
  State = 4,   // API used in the wrong state
  Abort = 5,   // a MAC / consistency check failed: some party deviated
};

class Error : public std::runtime_error {
 public:
  Error(ErrorCode code, const std::string& what) : std::runtime_error(what), code_(code) {}
  ErrorCode code() const noexcept { return code_; }

 private:
  ErrorCode code_;
};

[[noreturn]] void fail(ErrorCode code, const std::string& what);
inline void check(bool cond, ErrorCode code, const char* what) {
  if (!cond) fail(code, what);
}
inline void check(bool cond, ErrorCode code, const std::string& what) {
  if (!cond) fail(code, what);
}

std::string to_hex(const uint8_t* data, size_t len);
inline std::string to_hex(const Bytes& b) { return to_hex(b.data(), b.size()); }
Bytes from_hex(const std::string& hex);

// Little-endian binary writer.
class Writer {
 public:
  void u8(uint8_t v) { buf_.push_back(v); }
  void u32(uint32_t v) { raw(&v, 4); }
  void u64(uint64_t v) { raw(&v, 8); }
  void raw(const void* p, size_t n) {
    auto* b = static_cast<const uint8_t*>(p);
    buf_.insert(buf_.end(), b, b + n);
  }
  void bytes(const Bytes& b) {
    u64(b.size());
    raw(b.data(), b.size());
  }
  void str(const std::string& s) {
    u64(s.size());
    raw(s.data(), s.size());
  }
  void u32s(const std::vector<uint32_t>& v) {
    u64(v.size());
    raw(v.data(), v.size() * 4);
  }
  // Packs a vector of 0/1 values into bits (length-prefixed).
  void bits(const std::vector<uint8_t>& v);
  // Packs without a length prefix (the reader must know the count).
  void bits_raw(const uint8_t* v, size_t count);

  const Bytes& data() const { return buf_; }
  Bytes take() { return std::move(buf_); }
  size_t size() const { return buf_.size(); }

 private:
  Bytes buf_;
};

// Little-endian binary reader with bounds checks (throws ErrorCode::Format).
class Reader {
 public:
  Reader() = default;
  Reader(const uint8_t* p, size_t n) : p_(p), n_(n) {}
  explicit Reader(const Bytes& b) : p_(b.data()), n_(b.size()) {}

  uint8_t u8() {
    need(1);
    return p_[off_++];
  }
  uint32_t u32() {
    uint32_t v;
    raw(&v, 4);
    return v;
  }
  uint64_t u64() {
    uint64_t v;
    raw(&v, 8);
    return v;
  }
  void raw(void* out, size_t n) {
    need(n);
    std::memcpy(out, p_ + off_, n);
    off_ += n;
  }
  const uint8_t* ptr(size_t n) {
    need(n);
    const uint8_t* r = p_ + off_;
    off_ += n;
    return r;
  }
  Bytes bytes() {
    uint64_t n = u64();
    need(n);
    Bytes b(p_ + off_, p_ + off_ + n);
    off_ += n;
    return b;
  }
  std::string str() {
    uint64_t n = u64();
    need(n);
    std::string s(reinterpret_cast<const char*>(p_ + off_), n);
    off_ += n;
    return s;
  }
  std::vector<uint32_t> u32s() {
    uint64_t n = u64();
    need(n * 4);
    std::vector<uint32_t> v(n);
    raw(v.data(), n * 4);
    return v;
  }
  std::vector<uint8_t> bits();
  std::vector<uint8_t> bits_raw(size_t count);

  bool done() const { return off_ == n_; }
  void expect_done() const { check(done(), ErrorCode::Format, "trailing bytes"); }
  size_t remaining() const { return n_ - off_; }

 private:
  void need(uint64_t n) const {
    if (n > n_ - off_) fail(ErrorCode::Format, "truncated input");
  }
  const uint8_t* p_ = nullptr;
  size_t n_ = 0;
  size_t off_ = 0;
};

// Constant-time comparison.
bool ct_equal(const uint8_t* a, const uint8_t* b, size_t n);

}  // namespace pqc_mpc
