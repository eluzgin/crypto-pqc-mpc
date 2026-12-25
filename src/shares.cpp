#include "pqc_mpc/shares.h"

#include <cmath>

namespace pqc_mpc {

uint32_t theta_for_modulus(uint32_t modulus, uint32_t rho_bits) {
  check(modulus >= 3, ErrorCode::BadArg, "modulus too small");
  double bits = std::log2(double(modulus));
  return uint32_t(std::ceil(double(rho_bits) / bits));
}

const std::vector<uint32_t>& GlobalKeys::alpha(uint32_t modulus) const {
  for (auto& [m, a] : alphas)
    if (m == modulus) return a;
  fail(ErrorCode::BadArg, "no MAC key for modulus " + std::to_string(modulus));
}

void GlobalKeys::serialize(Writer& w) const {
  w.raw(delta.w, kBlockBytes);
  w.u32(uint32_t(alphas.size()));
  for (auto& [m, a] : alphas) {
    w.u32(m);
    w.u32s(a);
  }
}

GlobalKeys GlobalKeys::deserialize(Reader& r) {
  GlobalKeys g;
  r.raw(g.delta.w, kBlockBytes);
  uint32_t cnt = r.u32();
  check(cnt < 16, ErrorCode::Format, "bad global key count");
  for (uint32_t i = 0; i < cnt; ++i) {
    uint32_t m = r.u32();
    g.alphas.emplace_back(m, r.u32s());
  }
  return g;
}

// ---------------------------------------------------------------- BoolShares

void BoolShares::set(size_t i, const BoolShares& s, size_t si) {
  bit[i] = s.bit[si];
  for (size_t r = 0, R = rows(n); r < R; ++r) {
    mac[r * size + i] = s.mac[r * s.size + si];
    key[r * size + i] = s.key[r * s.size + si];
  }
}

void BoolShares::xor_elem(size_t i, const BoolShares& s, size_t si) {
  bit[i] ^= s.bit[si];
  for (size_t r = 0, R = rows(n); r < R; ++r) {
    mac[r * size + i] ^= s.mac[r * s.size + si];
    key[r * size + i] ^= s.key[r * s.size + si];
  }
}

void BoolShares::truncate(size_t count) {
  check(count <= size, ErrorCode::BadArg, "truncate out of range");
  const size_t R = rows(n);
  for (size_t r = 1; r < R; ++r) {
    std::copy(mac.begin() + r * size, mac.begin() + r * size + count, mac.begin() + r * count);
    std::copy(key.begin() + r * size, key.begin() + r * size + count, key.begin() + r * count);
  }
  bit.resize(count);
  mac.resize(R * count);
  key.resize(R * count);
  size = count;
}

void BoolShares::xor_const(size_t i, bool v, const Block& my_delta) {
  if (!v) return;
  if (me == 0)
    bit[i] ^= 1;
  else
    K(0, i) ^= my_delta;  // party 0's share flipped: adjust my key for it
}

void BoolShares::and_const(size_t i, bool v) {
  if (v) return;
  bit[i] = 0;
  for (size_t r = 0, R = rows(n); r < R; ++r) {
    mac[r * size + i] = Block{};
    key[r * size + i] = Block{};
  }
}

BoolShares& BoolShares::operator^=(const BoolShares& o) {
  check(o.size == size && o.n == n && o.me == me, ErrorCode::BadArg, "BoolShares size mismatch");
  for (size_t i = 0; i < size; ++i) bit[i] ^= o.bit[i];
  for (size_t i = 0; i < mac.size(); ++i) {
    mac[i] ^= o.mac[i];
    key[i] ^= o.key[i];
  }
  return *this;
}

void BoolShares::xor_public(const std::vector<uint8_t>& v, const Block& my_delta) {
  check(v.size() == size, ErrorCode::BadArg, "xor_public size mismatch");
  for (size_t i = 0; i < size; ++i) xor_const(i, v[i] & 1, my_delta);
}

void BoolShares::and_public(const std::vector<uint8_t>& v) {
  check(v.size() == size, ErrorCode::BadArg, "and_public size mismatch");
  for (size_t i = 0; i < size; ++i) and_const(i, v[i] & 1);
}

BoolShares BoolShares::slice(size_t start, size_t count) const {
  check(start + count <= size, ErrorCode::BadArg, "slice out of range");
  BoolShares r(n, me, count);
  std::copy(bit.begin() + start, bit.begin() + start + count, r.bit.begin());
  for (size_t j = 0, R = rows(n); j < R; ++j) {
    std::copy(mac.begin() + j * size + start, mac.begin() + j * size + start + count, r.mac.begin() + j * count);
    std::copy(key.begin() + j * size + start, key.begin() + j * size + start + count, r.key.begin() + j * count);
  }
  return r;
}

BoolShares BoolShares::gather(const std::vector<size_t>& idx) const {
  BoolShares r(n, me, idx.size());
  for (size_t i = 0; i < idx.size(); ++i) r.set(i, *this, idx[i]);
  return r;
}

void BoolShares::append(const BoolShares& o) { *this = concat({this, &o}); }

BoolShares BoolShares::concat(const std::vector<const BoolShares*>& parts) {
  check(!parts.empty(), ErrorCode::BadArg, "concat of nothing");
  size_t total = 0;
  for (auto* p : parts) total += p->size;
  BoolShares r(parts[0]->n, parts[0]->me, total);
  size_t off = 0;
  for (auto* p : parts) {
    check(p->n == r.n && p->me == r.me, ErrorCode::BadArg, "concat party mismatch");
    std::copy(p->bit.begin(), p->bit.end(), r.bit.begin() + off);
    for (size_t j = 0, R = rows(r.n); j < R; ++j) {
      std::copy(p->mac.begin() + j * p->size, p->mac.begin() + (j + 1) * p->size, r.mac.begin() + j * total + off);
      std::copy(p->key.begin() + j * p->size, p->key.begin() + (j + 1) * p->size, r.key.begin() + j * total + off);
    }
    off += p->size;
  }
  return r;
}

BoolShares BoolShares::from_public(uint32_t n, uint32_t me, const std::vector<uint8_t>& v, const Block& my_delta) {
  BoolShares r(n, me, v.size());
  r.xor_public(v, my_delta);
  return r;
}

void BoolShares::serialize(Writer& w) const {
  w.u32(n);
  w.u32(me);
  w.u64(size);
  w.bits_raw(bit.data(), size);
  for (size_t j = 0, R = rows(n); j < R; ++j) {  // rows in party order, as in format v1
    w.raw(mac.data() + j * size, size * kBlockBytes);
    w.raw(key.data() + j * size, size * kBlockBytes);
  }
}

BoolShares BoolShares::deserialize(Reader& r) {
  uint32_t n = r.u32(), me = r.u32();
  uint64_t size = r.u64();
  check(n >= 2 && n <= 1024 && me < n, ErrorCode::Format, "bad BoolShares header");
  // Every element carries 2 (n - 1) blocks: bound the allocation by the input.
  check(size <= r.remaining() / (2 * rows(n) * kBlockBytes), ErrorCode::Format, "bad BoolShares size");
  BoolShares s(n, me, size);
  s.bit = r.bits_raw(size);
  for (size_t j = 0, R = rows(n); j < R; ++j) {
    r.raw(s.mac.data() + j * size, size * kBlockBytes);
    r.raw(s.key.data() + j * size, size * kBlockBytes);
  }
  return s;
}

// --------------------------------------------------------------- ArithShares

ArithShares& ArithShares::operator+=(const ArithShares& o) {
  check(o.size == size && o.mod == mod && o.theta == theta && o.me == me, ErrorCode::BadArg, "ArithShares mismatch");
  for (size_t i = 0; i < size; ++i) val[i] = add_mod(val[i], o.val[i], mod);
  for (size_t i = 0; i < mac.size(); ++i) {
    mac[i] = add_mod(mac[i], o.mac[i], mod);
    key[i] = add_mod(key[i], o.key[i], mod);
  }
  return *this;
}

ArithShares& ArithShares::operator-=(const ArithShares& o) {
  check(o.size == size && o.mod == mod && o.theta == theta && o.me == me, ErrorCode::BadArg, "ArithShares mismatch");
  for (size_t i = 0; i < size; ++i) val[i] = sub_mod(val[i], o.val[i], mod);
  for (size_t i = 0; i < mac.size(); ++i) {
    mac[i] = sub_mod(mac[i], o.mac[i], mod);
    key[i] = sub_mod(key[i], o.key[i], mod);
  }
  return *this;
}

void ArithShares::negate() {
  for (auto& v : val) v = v ? mod - v : 0;
  for (auto& v : mac) v = v ? mod - v : 0;
  for (auto& v : key) v = v ? mod - v : 0;
}

void ArithShares::add_public(const std::vector<uint32_t>& v, const std::vector<uint32_t>& my_alpha) {
  check(v.size() == size, ErrorCode::BadArg, "add_public size mismatch");
  if (me == 0) {
    for (size_t i = 0; i < size; ++i) val[i] = add_mod(val[i], v[i] % mod, mod);
  } else {
    // party 0's share grew by v: K_me[x_0] -= alpha_me * v keeps M = K + alpha*x.
    for (uint32_t t = 0; t < theta; ++t) {
      uint32_t* k = key_row(0, t);
      for (size_t i = 0; i < size; ++i) k[i] = sub_mod(k[i], mul_mod(my_alpha[t], v[i] % mod, mod), mod);
    }
  }
}

void ArithShares::add_public_scalar(uint32_t c, const std::vector<uint32_t>& my_alpha) {
  add_public(std::vector<uint32_t>(size, c % mod), my_alpha);
}

ArithShares ArithShares::slice(size_t start, size_t count) const {
  check(start + count <= size, ErrorCode::BadArg, "slice out of range");
  return map_linear(count, [&](const uint32_t* in, uint32_t* out) { std::copy(in + start, in + start + count, out); });
}

ArithShares ArithShares::gather(const std::vector<size_t>& idx) const {
  return map_linear(idx.size(), [&](const uint32_t* in, uint32_t* out) {
    for (size_t i = 0; i < idx.size(); ++i) out[i] = in[idx[i]];
  });
}

void ArithShares::append(const ArithShares& o) { *this = concat({this, &o}); }

ArithShares ArithShares::concat(const std::vector<const ArithShares*>& parts) {
  check(!parts.empty(), ErrorCode::BadArg, "concat of nothing");
  const ArithShares& f = *parts[0];
  size_t total = 0;
  for (auto* p : parts) {
    check(p->mod == f.mod && p->theta == f.theta && p->me == f.me && p->n == f.n, ErrorCode::BadArg,
          "concat mismatch");
    total += p->size;
  }
  ArithShares r(f.n, f.me, f.mod, f.theta, total);
  size_t off = 0;
  for (auto* p : parts) {
    std::copy(p->val.begin(), p->val.end(), r.val.begin() + off);
    for (uint32_t j = 0; j < f.n; ++j)
      for (uint32_t t = 0; t < f.theta; ++t) {
        std::copy(p->mac_row(j, t), p->mac_row(j, t) + p->size, r.mac_row(j, t) + off);
        std::copy(p->key_row(j, t), p->key_row(j, t) + p->size, r.key_row(j, t) + off);
      }
    off += p->size;
  }
  return r;
}

void ArithShares::serialize(Writer& w) const {
  w.u32(n);
  w.u32(me);
  w.u32(mod);
  w.u32(theta);
  w.u64(size);
  w.raw(val.data(), size * 4);
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    w.raw(mac_row(j, 0), size_t(theta) * size * 4);
    w.raw(key_row(j, 0), size_t(theta) * size * 4);
  }
}

ArithShares ArithShares::deserialize(Reader& r) {
  uint32_t n = r.u32(), me = r.u32(), mod = r.u32(), theta = r.u32();
  uint64_t size = r.u64();
  check(n >= 2 && n <= 1024 && me < n && mod >= 3 && theta >= 1 && theta <= 16, ErrorCode::Format,
        "bad ArithShares header");
  check(size <= r.remaining() / 4, ErrorCode::Format, "bad ArithShares size");
  ArithShares s(n, me, mod, theta, size);
  r.raw(s.val.data(), size * 4);
  for (uint32_t j = 0; j < n; ++j) {
    if (j == me) continue;
    r.raw(s.mac_row(j, 0), size_t(theta) * size * 4);
    r.raw(s.key_row(j, 0), size_t(theta) * size * 4);
  }
  for (auto v : s.val) check(v < mod, ErrorCode::Format, "share out of range");
  return s;
}

}  // namespace pqc_mpc
