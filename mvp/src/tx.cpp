#include "tx.h"

#include <algorithm>
#include <stdexcept>

namespace mvp {

namespace {
const std::string kHeader = "PQMPC-TX-v1\n";

void check_key(const std::string& k) {
  if (k.empty() || k.size() > 32 || !std::all_of(k.begin(), k.end(), [](char c) { return (c >= 'a' && c <= 'z') || c == '_'; }))
    throw std::runtime_error("tx: bad field name '" + k + "' (use a-z and _)");
}
void check_value(const std::string& v) {
  if (v.empty() || v.size() > 256 || !std::all_of(v.begin(), v.end(), [](char c) { return c >= 0x20 && c < 0x7f; }))
    throw std::runtime_error("tx: field values must be 1-256 printable ASCII characters");
}

void finish(Tx& t) {
  for (const char* k : {"to", "asset", "amount"})
    if (!t.fields.count(k)) throw std::runtime_error(std::string("tx: missing field '") + k + "'");
  const std::string& a = t.fields["amount"];
  if (a.size() > 19 || !std::all_of(a.begin(), a.end(), [](char c) { return c >= '0' && c <= '9'; }) ||
      (a.size() > 1 && a[0] == '0'))
    throw std::runtime_error("tx: amount must be a decimal integer (minor units)");
  t.amount = std::stoull(a);
}
}  // namespace

Tx Tx::parse_json(const std::string& s) {
  Tx t;
  size_t i = 0;
  auto ws = [&] {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) ++i;
  };
  auto expect = [&](char c) {
    ws();
    if (i >= s.size() || s[i] != c) throw std::runtime_error(std::string("tx: expected '") + c + "'");
    ++i;
  };
  auto str = [&]() {
    expect('"');
    std::string v;
    while (i < s.size() && s[i] != '"') {
      if (s[i] == '\\') throw std::runtime_error("tx: escapes are not supported");
      v += s[i++];
    }
    if (i >= s.size()) throw std::runtime_error("tx: unterminated string");
    ++i;
    return v;
  };
  expect('{');
  ws();
  if (i < s.size() && s[i] == '}') throw std::runtime_error("tx: empty object");
  for (;;) {
    std::string k = str();
    expect(':');
    ws();
    std::string v;
    if (i < s.size() && s[i] == '"') {
      v = str();
    } else {
      while (i < s.size() && s[i] >= '0' && s[i] <= '9') v += s[i++];
      if (v.empty()) throw std::runtime_error("tx: values must be strings or non-negative integers");
    }
    check_key(k);
    check_value(v);
    if (!t.fields.emplace(k, v).second) throw std::runtime_error("tx: duplicate field '" + k + "'");
    ws();
    if (i < s.size() && s[i] == ',') {
      ++i;
      continue;
    }
    expect('}');
    break;
  }
  ws();
  if (i != s.size()) throw std::runtime_error("tx: trailing data");
  finish(t);
  return t;
}

Bytes Tx::canonical() const {
  std::string out = kHeader;
  for (auto& [k, v] : fields) out += k + "=" + v + "\n";
  return Bytes(out.begin(), out.end());
}

Tx Tx::parse_canonical(const Bytes& b) {
  const std::string s(b.begin(), b.end());
  if (s.compare(0, kHeader.size(), kHeader) != 0) throw std::runtime_error("tx: bad header");
  Tx t;
  for (const std::string& line : split(s.substr(kHeader.size()), '\n')) {
    const auto eq = line.find('=');
    if (eq == std::string::npos) throw std::runtime_error("tx: bad line");
    const std::string k = line.substr(0, eq), v = line.substr(eq + 1);
    check_key(k);
    check_value(v);
    if (!t.fields.emplace(k, v).second) throw std::runtime_error("tx: duplicate field");
  }
  finish(t);
  if (t.canonical() != b) throw std::runtime_error("tx: not in canonical form");
  return t;
}

std::string Tx::describe() const {
  std::string d = "tx " + id() + ":";
  for (auto& [k, v] : fields) d += " " + k + "=" + v;
  return d;
}

std::string Policy::check(const Tx& tx) const {
  if (tx.amount > max_amount)
    return "amount " + std::to_string(tx.amount) + " exceeds this party's limit " + std::to_string(max_amount);
  const std::string& asset = tx.fields.at("asset");
  if (!assets.empty() && std::find(assets.begin(), assets.end(), asset) == assets.end())
    return "asset " + asset + " is not allowed by this party";
  const std::string& to = tx.fields.at("to");
  if (!allow_to.empty() && std::find(allow_to.begin(), allow_to.end(), to) == allow_to.end())
    return "recipient " + to + " is not on this party's allowlist";
  return "";
}

}  // namespace mvp
