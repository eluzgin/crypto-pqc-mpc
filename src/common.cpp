#include "pqc_mpc/common.h"

namespace pqc_mpc {

void fail(ErrorCode code, const std::string& what) { throw Error(code, what); }

std::string to_hex(const uint8_t* data, size_t len) {
  static const char* digits = "0123456789abcdef";
  std::string s;
  s.reserve(len * 2);
  for (size_t i = 0; i < len; ++i) {
    s.push_back(digits[data[i] >> 4]);
    s.push_back(digits[data[i] & 15]);
  }
  return s;
}

Bytes from_hex(const std::string& hex) {
  check(hex.size() % 2 == 0, ErrorCode::BadArg, "odd hex length");
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    fail(ErrorCode::BadArg, "bad hex digit");
  };
  Bytes out(hex.size() / 2);
  for (size_t i = 0; i < out.size(); ++i) out[i] = uint8_t(nib(hex[2 * i]) << 4 | nib(hex[2 * i + 1]));
  return out;
}

void Writer::bits_raw(const uint8_t* v, size_t count) {
  size_t start = buf_.size();
  buf_.resize(start + (count + 7) / 8, 0);
  uint8_t* out = buf_.data() + start;
  for (size_t i = 0; i < count; ++i) out[i >> 3] |= uint8_t((v[i] & 1) << (i & 7));
}

void Writer::bits(const std::vector<uint8_t>& v) {
  u64(v.size());
  bits_raw(v.data(), v.size());
}

std::vector<uint8_t> Reader::bits_raw(size_t count) {
  const uint8_t* in = ptr((count + 7) / 8);
  std::vector<uint8_t> v(count);
  for (size_t i = 0; i < count; ++i) v[i] = (in[i >> 3] >> (i & 7)) & 1;
  return v;
}

std::vector<uint8_t> Reader::bits() {
  uint64_t n = u64();
  check(n <= remaining() * 8, ErrorCode::Format, "bad bit vector length");
  return bits_raw(n);
}

bool ct_equal(const uint8_t* a, const uint8_t* b, size_t n) {
  uint8_t d = 0;
  for (size_t i = 0; i < n; ++i) d |= a[i] ^ b[i];
  return d == 0;
}

}  // namespace pqc_mpc
