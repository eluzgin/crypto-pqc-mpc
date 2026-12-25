# MVP: threshold ML-DSA signing across networked parties.
# Builds the library from the parent directory; the library itself is unchanged.
cmake_minimum_required(VERSION 3.16)
project(pqmpc_mvp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

set(PQMPC_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(PQMPC_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/.. pqc_mpc EXCLUDE_FROM_ALL)

# OpenSSL >= 3.5 for TLS 1.3 with ML-KEM key exchange and ML-DSA certificates.
if(NOT OPENSSL_ROOT_DIR)
  foreach(d /opt/homebrew/opt/openssl@3.6 /opt/homebrew/opt/openssl@3.5 /opt/homebrew/opt/openssl@3 /usr/local/opt/openssl@3)
    if(EXISTS ${d}/include/openssl/ssl.h)
      set(OPENSSL_ROOT_DIR ${d})
      break()
    endif()
  endforeach()
endif()
find_package(OpenSSL 3.5 REQUIRED)

add_executable(pqmpc
  src/main.cpp src/util.cpp src/tx.cpp src/net.cpp src/session.cpp src/ops.cpp src/node.cpp)
target_link_libraries(pqmpc PRIVATE pqc_mpc OpenSSL::SSL OpenSSL::Crypto)
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
  target_compile_options(pqmpc PRIVATE -Wall -Wextra -Wshadow)
endif()
