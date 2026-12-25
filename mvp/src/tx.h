// Demo transactions: a flat JSON object of string / integer fields.
//
// The bytes that are signed are a canonical encoding, not the JSON text, so
// that every party signs exactly what it checked:
//   PQMPC-TX-v1\n
//   <key>=<value>\n   (keys sorted)
// Required fields: to, asset, amount (decimal integer in minor units).
#pragma once

#include <map>
#include <string>

#include "util.h"

namespace mvp {

struct Tx {
  std::map<std::string, std::string> fields;
  uint64_t amount = 0;

  static Tx parse_json(const std::string& text);    // throws std::runtime_error
  static Tx parse_canonical(const Bytes& b);        // throws
  Bytes canonical() const;
  std::string id() const { return hex(sha3(canonical())).substr(0, 16); }
  std::string describe() const;  // one line for logs and approval prompts
};

// Per-node signing policy: every party checks every transaction itself.
struct Policy {
  uint64_t max_amount = UINT64_MAX;
  std::vector<std::string> assets;  // empty: any
  std::vector<std::string> allow_to;  // empty: any
  // Empty string: allowed; otherwise the reason it is refused.
  std::string check(const Tx& tx) const;
};

}  // namespace mvp
