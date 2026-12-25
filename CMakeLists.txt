cmake_minimum_required(VERSION 3.16)
project(crypto_pqc_mpc VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

set(PQMPC_LAMBDA_BITS 128 CACHE STRING "Garbling label / TinyOT MAC length in bits (128 or 256)")
set_property(CACHE PQMPC_LAMBDA_BITS PROPERTY STRINGS 128 256)
option(PQMPC_BUILD_TESTS "Build tests" ON)
option(PQMPC_BUILD_EXAMPLES "Build examples" ON)

add_library(pqc_mpc
  src/common.cpp
  src/keccak.cpp
  src/random.cpp
  src/mldsa.cpp
  src/mlkem.cpp
  src/ot.cpp
  src/silent_ot.cpp
  src/parallel.cpp
  src/preprocess.cpp
  src/shares.cpp
  src/dealer.cpp
  src/protocol.cpp
  src/circuit.cpp
  src/mpc.cpp
  src/garble.cpp
  src/tmldsa_circuits.cpp
  src/tmldsa.cpp)
target_include_directories(pqc_mpc PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:include>)
target_compile_definitions(pqc_mpc PUBLIC PQMPC_LAMBDA_BITS=${PQMPC_LAMBDA_BITS})
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
  target_compile_options(pqc_mpc PRIVATE -Wall -Wextra -Wshadow)
endif()
find_package(Threads REQUIRED)
target_link_libraries(pqc_mpc PUBLIC Threads::Threads)

include(GNUInstallDirs)
install(TARGETS pqc_mpc ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR} LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(DIRECTORY include/pqc_mpc DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

if(PQMPC_BUILD_EXAMPLES)
  add_executable(pqc_mpc_demo examples/demo.cpp)
  target_link_libraries(pqc_mpc_demo PRIVATE pqc_mpc)
endif()

if(PQMPC_BUILD_TESTS)
  enable_testing()
  add_executable(pqc_mpc_tests tests/test_main.cpp tests/test_primitives.cpp tests/test_circuits.cpp
                               tests/test_mpc.cpp tests/test_tmldsa.cpp
                               tests/test_preprocess.cpp)
  target_link_libraries(pqc_mpc_tests PRIVATE pqc_mpc)
  add_test(NAME unit_fast COMMAND pqc_mpc_tests --fast)
  add_test(NAME threshold_mldsa COMMAND pqc_mpc_tests --slow)
  set_tests_properties(threshold_mldsa PROPERTIES TIMEOUT 3600)
  # Fully dealer-free keygen and signing: minutes and GBs per attempt.
  # Opt-in: configure with -DPQMPC_HEAVY_TESTS=ON (or run pqc_mpc_tests --heavy).
  option(PQMPC_HEAVY_TESTS "Register the fully dealer-free signing test with ctest" OFF)
  if(PQMPC_HEAVY_TESTS)
    add_test(NAME dealer_free_signing COMMAND pqc_mpc_tests --heavy)
    set_tests_properties(dealer_free_signing PROPERTIES TIMEOUT 7200 LABELS heavy)
  endif()

  find_program(OPENSSL_BIN openssl
    HINTS /opt/homebrew/opt/openssl@3.6/bin /opt/homebrew/opt/openssl@3.5/bin /opt/homebrew/opt/openssl@3/bin
          /usr/local/opt/openssl@3/bin
    NO_DEFAULT_PATH)
  if(NOT OPENSSL_BIN)
    find_program(OPENSSL_BIN openssl)
  endif()
  add_executable(pqc_mpc_kemtool tests/kemtool.cpp)
  target_link_libraries(pqc_mpc_kemtool PRIVATE pqc_mpc)
  if(OPENSSL_BIN)
    add_test(NAME openssl_mlkem_interop
      COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/scripts/openssl_mlkem_interop.sh $<TARGET_FILE:pqc_mpc_kemtool> ${OPENSSL_BIN})
  endif()
  if(OPENSSL_BIN AND PQMPC_BUILD_EXAMPLES)
    add_test(NAME openssl_interop
      COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/scripts/openssl_interop.sh $<TARGET_FILE:pqc_mpc_demo> ${OPENSSL_BIN})
    set_tests_properties(openssl_interop PROPERTIES TIMEOUT 3600)
  endif()
endif()
