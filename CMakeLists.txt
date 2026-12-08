cmake_minimum_required(VERSION 3.20)
project(tormin C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Module banners carry UTF-8 punctuation (em-dashes); pin the source charset
# so MSVC never falls back to the system codepage (C4819 / mojibake).
if (MSVC)
  add_compile_options(/utf-8)
endif()

# Audit lane (docs/COMPLIANCE.md): TORMIN_HARDEN=ON enables strict diagnostics
# with warnings-as-errors. The default build keeps its current (lenient)
# settings so unit/live flows are untouched; scripts/build_audit.cmd uses this.
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
option(TORMIN_HARDEN "strict compiler diagnostics + /WX (audit lane)" OFF)
if (TORMIN_HARDEN)
  if (MSVC AND NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
    add_compile_options(/W4 /permissive- /sdl /guard:cf /WX /wd4255 /wd4668 /wd4820
                        /wd4710 /wd4711 /wd5045)
    add_link_options(/guard:cf /CETCOMPAT)
  elseif (CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    add_compile_options(-Wall -Wextra -Wconversion -Wsign-conversion -Wvla
                        -Wshadow -Wformat=2 -Werror)
  endif()
endif()

if (NOT WIN32)
  message(FATAL_ERROR "tormin: Windows x64 support in this snapshot")
endif()

set(TM_OPENSSL_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/third_party" CACHE PATH "")
set(TM_OPENSSL_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/third_party/src/openssl-3.2.3/include" CACHE PATH "")

# External link deps now attach at the consumers (CLI, tests): the tormin
# library itself resolves nothing but its own objects (ADR-013).
set(TM_EXT_LIBS "${TM_OPENSSL_ROOT}/libssl.lib" "${TM_OPENSSL_ROOT}/libcrypto.lib" ws2_32.lib crypt32.lib)

# Sources are listed explicitly, one block per directory, each anchored to the
# torspec book it implements primarily (secondary spec citations live in the
# file banners and in docs/spec-map.md). No file(GLOB): a new .c must be added
# here on purpose.
#
# Cross-module references are relative includes from the including file
# (e.g. #include "../common/proto.h"); the only include roots are the public
# header directory (PUBLIC) and OpenSSL (PRIVATE). Public surface is
# include/tormin/tormin.h ONLY - CODING_STYLE rules 3 and 10.

set(TORMIN_COMMON
  sources/tormin/protocol/common/util.c
  sources/tormin/protocol/common/net.c)

set(TORMIN_TOR_SPEC
  sources/tormin/protocol/tor-spec/cell.c
  sources/tormin/protocol/tor-spec/relaymsg.c
  sources/tormin/protocol/tor-spec/channel.c
  sources/tormin/protocol/tor-spec/tls.c
  sources/tormin/protocol/tor-spec/cert.c
  sources/tormin/protocol/tor-spec/crypto.c
  sources/tormin/protocol/tor-spec/ntor.c
  sources/tormin/protocol/tor-spec/circuit.c
  sources/tormin/protocol/tor-spec/build.c
  sources/tormin/protocol/tor-spec/client.c)

set(TORMIN_DIR_SPEC
  sources/tormin/protocol/dir-spec/authcerts.c
  sources/tormin/protocol/dir-spec/consensus.c
  sources/tormin/protocol/dir-spec/microdesc.c
  sources/tormin/protocol/dir-spec/dirhttp.c
  sources/tormin/protocol/dir-spec/bootstrap.c
  sources/tormin/protocol/dir-spec/cache.c
  sources/tormin/protocol/dir-spec/fallback_dirs.c
  sources/tormin/protocol/dir-spec/policy.c)

set(TORMIN_PATH_SPEC
  sources/tormin/protocol/path-spec/pathsel.c)

set(TORMIN_REND_SPEC
  sources/tormin/protocol/rend-spec/rend.c
  sources/tormin/protocol/rend-spec/rend_client.c
  sources/tormin/protocol/rend-spec/rend_intro.c)

set(TORMIN_EXT_SPEC
  sources/tormin/protocol/ext-spec/socks.c)

# public-API facade: part of the library (needs the internals)
set(TORMIN_API
  sources/tormin/tormin.c)

add_library(tormin STATIC
  ${TORMIN_COMMON} ${TORMIN_TOR_SPEC} ${TORMIN_DIR_SPEC} ${TORMIN_PATH_SPEC}
  ${TORMIN_REND_SPEC} ${TORMIN_EXT_SPEC} ${TORMIN_API})
target_include_directories(tormin PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include) # pure C99: no OS, no OpenSSL (gate in scripts/ci.ps1)


# The CLI sees ONLY the public header: no internal include roots are added.
# Target and artifact are both tormin-cli, mirroring sources/tormin-cli/main.c.
# Reference backend objects: the OS half of tormin lives here, selected per
# interface family (ADR-013). Tests and the CLI link these; embedders may
# substitute their own implementations of the section-2 interfaces.
set(TM_TRANSPORT winsock CACHE STRING "transport backend family")
set(TM_CLOCK win CACHE STRING "clock backend family")
set(TM_CRYPTO openssl CACHE STRING "crypto backend family")
set(TM_TLS openssl CACHE STRING "TLS backend family")
add_library(tormin_backends OBJECT
  sources/tormin-cli/backends/transport/${TM_TRANSPORT}.c
  sources/tormin-cli/backends/store/fs.c
  sources/tormin-cli/backends/clock/${TM_CLOCK}.c
  sources/tormin-cli/backends/crypto/${TM_CRYPTO}.c
  sources/tormin-cli/backends/tls/${TM_TLS}.c
  sources/tormin-cli/backends/reference.c)
target_include_directories(tormin_backends PRIVATE ${TM_OPENSSL_INCLUDE})
# Reference backend archive (for api_proof and for embedders that prefer a
# .lib over compiling the .c files).
add_library(tormin_backends_lib STATIC $<TARGET_OBJECTS:tormin_backends>)
set_target_properties(tormin_backends_lib PROPERTIES OUTPUT_NAME tormin_backends)
target_include_directories(tormin_backends PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
add_executable(tormin-cli sources/tormin-cli/main.c $<TARGET_OBJECTS:tormin_backends>)
target_link_libraries(tormin-cli PRIVATE tormin ${TM_EXT_LIBS})

# place the OpenSSL DLLs next to all build outputs
file(GLOB TM_DLLS "${TM_OPENSSL_ROOT}/bin/*.dll")
foreach(dll ${TM_DLLS})
  file(COPY ${dll} DESTINATION "${CMAKE_CURRENT_BINARY_DIR}")
endforeach()

enable_testing()

set(TM_MOCKNET_SOURCES
  ${CMAKE_CURRENT_SOURCE_DIR}/tests/support/mocknet_run.c
  ${CMAKE_CURRENT_SOURCE_DIR}/tests/support/mocknet_build.c)

# Unit tests. The onion-service fetch scenarios drive the mock network
# (localhost sockets only, never the Tor network), so test_onion links the
# same support sources it_mocknet uses and gets a bounded timeout.
set(TM_UNIT_TESTS
  test_cell test_cert test_channel test_circuit test_consensus test_crypto
  test_ntor test_ntor3 test_ntor3_vec test_onion test_pathsel test_policy
  test_rend test_util)
foreach(n ${TM_UNIT_TESTS})
  add_executable(${n} tests/unit/${n}.c $<TARGET_OBJECTS:tormin_backends>)
  target_link_libraries(${n} PRIVATE tormin ${TM_EXT_LIBS})
  target_include_directories(${n} PRIVATE ${TM_OPENSSL_INCLUDE})
  add_test(NAME ${n} COMMAND ${n} ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures)
  set_tests_properties(${n} PROPERTIES LABELS unit)
  if (n STREQUAL "test_onion")
    target_sources(test_onion PRIVATE ${TM_MOCKNET_SOURCES})
    set_tests_properties(test_onion PROPERTIES TIMEOUT 90)
  endif()
endforeach()

# Integration: localhost mocknet mesh.
add_executable(it_mocknet tests/integ/it_mocknet.c ${TM_MOCKNET_SOURCES} $<TARGET_OBJECTS:tormin_backends>)
target_link_libraries(it_mocknet PRIVATE tormin ${TM_EXT_LIBS})
target_include_directories(it_mocknet PRIVATE ${TM_OPENSSL_INCLUDE})
add_test(NAME it_mocknet COMMAND it_mocknet)
set_tests_properties(it_mocknet PROPERTIES LABELS integ TIMEOUT 120)

# Live tests: always compiled; registered with ctest only via -DTORMIN_LIVE=ON.
option(TORMIN_LIVE "register tests requiring the real Tor network (lt_live, lt_onion) with ctest" OFF)
foreach(n lt_live lt_onion)
  add_executable(${n} tests/live/${n}.c $<TARGET_OBJECTS:tormin_backends>)
  target_link_libraries(${n} PRIVATE tormin ${TM_EXT_LIBS})
  target_include_directories(${n} PRIVATE ${TM_OPENSSL_INCLUDE})
  if (TORMIN_LIVE)
    add_test(NAME ${n} COMMAND ${n})
    set_tests_properties(${n} PROPERTIES LABELS live TIMEOUT 1200)
  endif()
endforeach()
