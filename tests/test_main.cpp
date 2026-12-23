#include <chrono>
#include <cstring>

#include "test.h"

namespace t {
std::vector<Case>& registry() {
  static std::vector<Case> r;
  return r;
}
}  // namespace t

int main(int argc, char** argv) {
  bool fast = true, slow = true, heavy = false;
  const char* only = nullptr;
  for (int i = 1; i < argc; ++i) {
    if (!std::strcmp(argv[i], "--fast")) slow = false;
    else if (!std::strcmp(argv[i], "--slow")) fast = false;
    else if (!std::strcmp(argv[i], "--heavy")) fast = slow = false, heavy = true;
    else only = argv[i];
  }
  int failed = 0, run = 0;
  for (auto& c : t::registry()) {
    if (only && !std::strstr(c.name, only)) continue;
    const bool want = c.kind == 0 ? fast : c.kind == 1 ? slow : heavy;
    if (!only && !want) continue;
    ++run;
    auto t0 = std::chrono::steady_clock::now();
    std::printf("[ RUN  ] %s\n", c.name);
    std::fflush(stdout);
    try {
      c.fn();
      double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
      std::printf("[  OK  ] %s (%.2fs)\n", c.name, s);
    } catch (const t::Failure& f) {
      ++failed;
      std::printf("[ FAIL ] %s: %s\n", c.name, f.msg.c_str());
    } catch (const std::exception& e) {
      ++failed;
      std::printf("[ FAIL ] %s: exception: %s\n", c.name, e.what());
    }
    std::fflush(stdout);
  }
  std::printf("%d/%d tests passed\n", run - failed, run);
  return failed ? 1 : 0;
}
