#include "pqc_mpc/parallel.h"

#include <algorithm>
#include <atomic>
#include <exception>
#include <thread>
#include <vector>

namespace pqc_mpc {

namespace {
std::atomic<unsigned>& setting() {
  static std::atomic<unsigned> v{0};
  return v;
}
}  // namespace

unsigned threads() {
  unsigned v = setting().load();
  if (v == 0) {
    v = std::thread::hardware_concurrency();
    v = std::clamp<unsigned>(v, 1, 16);
  }
  return v;
}

void set_threads(unsigned count) { setting().store(std::clamp<unsigned>(count, 1, 64)); }

void parallel_for(size_t count, const std::function<void(size_t, size_t, unsigned)>& fn) {
  if (count == 0) return;
  const unsigned t = unsigned(std::min<size_t>(threads(), count));
  if (t <= 1) {
    fn(0, count, 0);
    return;
  }
  std::vector<std::thread> pool;
  std::vector<std::exception_ptr> errs(t);
  for (unsigned w = 0; w < t; ++w) {
    const size_t lo = count * w / t, hi = count * (w + 1) / t;
    pool.emplace_back([&, w, lo, hi] {
      try {
        fn(lo, hi, w);
      } catch (...) {
        errs[w] = std::current_exception();
      }
    });
  }
  for (auto& th : pool) th.join();
  for (auto& e : errs)
    if (e) std::rethrow_exception(e);
}

}  // namespace pqc_mpc
