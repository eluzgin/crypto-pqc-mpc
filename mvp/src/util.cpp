#include "util.h"

#include <chrono>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>

#include "pqc_mpc/keccak.h"
#include "pqc_mpc/random.h"

namespace mvp {

std::string hex(const uint8_t* p, size_t n) {
  static const char* d = "0123456789abcdef";
  std::string s(2 * n, '0');
  for (size_t i = 0; i < n; ++i) {
    s[2 * i] = d[p[i] >> 4];
    s[2 * i + 1] = d[p[i] & 15];
  }
  return s;
}

Bytes unhex(const std::string& s) {
  auto v = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  if (s.size() % 2) throw std::runtime_error("bad hex");
  Bytes b(s.size() / 2);
  for (size_t i = 0; i < b.size(); ++i) {
    int hi = v(s[2 * i]), lo = v(s[2 * i + 1]);
    if (hi < 0 || lo < 0) throw std::runtime_error("bad hex");
    b[i] = uint8_t(hi * 16 + lo);
  }
  return b;
}

Bytes read_file(const std::string& path) {
  std::ifstream f(path, std::ios::binary);
  if (!f) throw std::runtime_error("cannot read " + path);
  return Bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

void write_file_atomic(const std::string& path, const Bytes& data) {
  const std::string tmp = path + ".tmp";
  {
    std::FILE* f = std::fopen(tmp.c_str(), "wb");
    if (!f) throw std::runtime_error("cannot write " + tmp);
    const bool ok = std::fwrite(data.data(), 1, data.size(), f) == data.size() && std::fflush(f) == 0;
    std::fclose(f);
    if (!ok) throw std::runtime_error("write failed: " + tmp);
  }
  std::filesystem::rename(tmp, path);
}

bool file_exists(const std::string& path) { return std::filesystem::exists(path); }
void make_dirs(const std::string& path) { std::filesystem::create_directories(path); }

Bytes random_bytes(size_t n) {
  Bytes b(n);
  pqc_mpc::os_random(b.data(), n);
  return b;
}

Bytes sha3(const Bytes& b) { return pqc_mpc::sha3_256(b.data(), b.size()); }

Addr Addr::parse(const std::string& s) {
  const auto c = s.rfind(':');
  if (c == std::string::npos) throw std::runtime_error("expected host:port, got '" + s + "'");
  Addr a;
  a.host = s.substr(0, c);
  const unsigned long p = std::stoul(s.substr(c + 1));
  if (p == 0 || p > 65535) throw std::runtime_error("bad port in '" + s + "'");
  a.port = uint16_t(p);
  return a;
}

std::string trim(const std::string& s) {
  size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
  return a == std::string::npos ? "" : s.substr(a, b - a + 1);
}

std::vector<std::string> split(const std::string& s, char sep) {
  std::vector<std::string> out;
  std::string cur;
  std::istringstream in(s);
  while (std::getline(in, cur, sep)) {
    cur = trim(cur);
    if (!cur.empty()) out.push_back(cur);
  }
  return out;
}

Config Config::load(const std::string& path) {
  std::ifstream f(path);
  if (!f) throw std::runtime_error("cannot read config " + path);
  Config c;
  c.dir = std::filesystem::absolute(path).parent_path().string();
  std::string line;
  int no = 0;
  while (std::getline(f, line)) {
    ++no;
    if (auto h = line.find('#'); h != std::string::npos) line.resize(h);
    line = trim(line);
    if (line.empty()) continue;
    const auto eq = line.find('=');
    if (eq == std::string::npos) throw std::runtime_error(path + ":" + std::to_string(no) + ": expected key = value");
    c.kv_.emplace(trim(line.substr(0, eq)), trim(line.substr(eq + 1)));
  }
  return c;
}

std::string Config::get(const std::string& k, const std::string& def) const {
  auto it = kv_.find(k);
  return it == kv_.end() ? def : it->second;
}
std::string Config::need(const std::string& k) const {
  auto it = kv_.find(k);
  if (it == kv_.end()) throw std::runtime_error("config: missing '" + k + "'");
  return it->second;
}
uint64_t Config::num(const std::string& k, uint64_t def) const {
  auto it = kv_.find(k);
  return it == kv_.end() ? def : std::stoull(it->second);
}
std::vector<std::string> Config::all(const std::string& k) const {
  std::vector<std::string> v;
  for (auto [a, b] = kv_.equal_range(k); a != b; ++a) v.push_back(a->second);
  return v;
}
std::string Config::path(const std::string& k) const {
  std::filesystem::path p(need(k));
  return p.is_absolute() ? p.string() : (std::filesystem::path(dir) / p).string();
}

namespace {
std::mutex log_mu;
std::string log_prefix = "pqmpc";
}  // namespace

void set_log_prefix(const std::string& p) {
  std::lock_guard<std::mutex> g(log_mu);
  log_prefix = p;
}

void log(const std::string& msg) {
  const auto now = std::chrono::system_clock::now();
  const std::time_t t = std::chrono::system_clock::to_time_t(now);
  std::tm tm{};
  localtime_r(&t, &tm);
  char ts[16];
  std::strftime(ts, sizeof ts, "%H:%M:%S", &tm);
  std::lock_guard<std::mutex> g(log_mu);
  std::cout << "[" << log_prefix << " " << ts << "] " << msg << std::endl;
}

}  // namespace mvp
