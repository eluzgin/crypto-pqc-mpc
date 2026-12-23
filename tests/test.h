// Minimal test framework.
#pragma once

#include <cstdio>
#include <functional>
#include <string>
#include <vector>

#include "pqc_mpc/pqc_mpc.h"

namespace t {

struct Case {
  const char* name;
  int kind;  // 0 fast, 1 slow, 2 heavy (run only with --heavy or by name)
  std::function<void()> fn;
};
std::vector<Case>& registry();
struct Reg {
  Reg(const char* name, int kind, std::function<void()> fn) { registry().push_back({name, kind, std::move(fn)}); }
};
struct Failure {
  std::string msg;
};

#define T_CAT2(a, b) a##b
#define T_CAT(a, b) T_CAT2(a, b)
#define TEST_CASE(name) \
  static void T_CAT(test_, name)(); \
  static t::Reg T_CAT(reg_, name)(#name, 0, T_CAT(test_, name)); \
  static void T_CAT(test_, name)()
#define SLOW_TEST_CASE(name) \
  static void T_CAT(test_, name)(); \
  static t::Reg T_CAT(reg_, name)(#name, 1, T_CAT(test_, name)); \
  static void T_CAT(test_, name)()
#define HEAVY_TEST_CASE(name) \
  static void T_CAT(test_, name)(); \
  static t::Reg T_CAT(reg_, name)(#name, 2, T_CAT(test_, name)); \
  static void T_CAT(test_, name)()
#define REQUIRE(cond)                                                                                  \
  do {                                                                                                 \
    if (!(cond)) throw t::Failure{std::string(__FILE__) + ":" + std::to_string(__LINE__) + ": " #cond}; \
  } while (0)
#define REQUIRE_THROWS_CODE(expr, ec)                                                       \
  do {                                                                                      \
    bool thrown_ = false;                                                                   \
    try {                                                                                   \
      expr;                                                                                 \
    } catch (const pqc_mpc::Error& e_) {                                                    \
      thrown_ = e_.code() == (ec);                                                          \
      if (!thrown_) std::printf("    (got error code %d: %s)\n", int(e_.code()), e_.what()); \
    }                                                                                       \
    REQUIRE(thrown_);                                                                       \
  } while (0)

// A protocol running an arbitrary coroutine, for tests.
class FnProtocol : public pqc_mpc::Protocol {
 public:
  using Fn = std::function<pqc_mpc::Task<void>(pqc_mpc::Protocol&)>;
  FnProtocol(uint32_t n, uint32_t me, Fn f) : Protocol(n, me, 0x54455354), f_(std::move(f)) {}

 protected:
  pqc_mpc::Task<void> body() override { co_await f_(*this); }

 private:
  Fn f_;
};

}  // namespace t
