// Small helpers for the MVP: config files, hex, files, logging.
#pragma once

#include <cstdint>
#include <map>
#include <mutex>
#include <stdexcept>
#include <string>
#include <vector>

#include "pqc_mpc/common.h"

namespace mvp {

using pqc_mpc::Bytes;

std::string hex(const uint8_t* p, size_t n);
inline std::string hex(const Bytes& b) { return hex(b.data(), b.size()); }
Bytes unhex(const std::string& s);  // throws std::runtime_error

Bytes read_file(const std::string& path);  // throws
// Writes via a temporary file and rename, so a crash never leaves a torn file.
void write_file_atomic(const std::string& path, const Bytes& data);
bool file_exists(const std::string& path);
void make_dirs(const std::string& path);

Bytes random_bytes(size_t n);
Bytes sha3(const Bytes& b);

// host:port
struct Addr {
  std::string host;
  uint16_t port = 0;
  static Addr parse(const std::string& s);  // throws
  std::string str() const { return host + ":" + std::to_string(port); }
};

// "key = value" lines; '#' starts a comment; keys may repeat.
class Config {
 public:
  static Config load(const std::string& path);
  bool has(const std::string& k) const { return kv_.count(k) != 0; }
  std::string get(const std::string& k, const std::string& def = "") const;
  std::string need(const std::string& k) const;  // throws if missing
  uint64_t num(const std::string& k, uint64_t def) const;
  std::vector<std::string> all(const std::string& k) const;
  std::string dir;  // directory of the file: relative paths resolve against it
  std::string path(const std::string& k) const;  // need(k), resolved against dir

 private:
  std::multimap<std::string, std::string> kv_;
};

std::vector<std::string> split(const std::string& s, char sep);
std::string trim(const std::string& s);

// Thread-safe logging with a node prefix.
void set_log_prefix(const std::string& p);
void log(const std::string& msg);

}  // namespace mvp
