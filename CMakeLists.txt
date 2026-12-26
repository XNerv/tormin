cmake_minimum_required(VERSION 3.20)
project(tormin C)

include(cmake/TorminBuild.cmake)
include(cmake/modules/BuildSupport.cmake)
include(cmake/modules/PlatformSupport.cmake)

if(NOT PLATFORM_SUPPORT_IS_WINDOWS)
  add_compile_definitions(_GNU_SOURCE _POSIX_C_SOURCE=200809L)
endif()

if(NOT PLATFORM_SUPPORT_IS_WINDOWS AND NOT PLATFORM_SUPPORT_IS_POSIX)
  message(FATAL_ERROR "tormin: unsupported platform")
endif()

include(cmake/TorminBackends.cmake)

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
build_support_set_c99(tormin)
target_include_directories(tormin PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include) # pure C99: no OS, no OpenSSL (gate in scripts/ci.ps1)


# The CLI sees ONLY the public header: no internal include roots are added.
# Target and artifact are both tormin-cli, mirroring sources/tormin-cli/main.c.
# Reference backend objects: the OS half of tormin lives here, selected per
# interface family (ADR-013). Tests and the CLI link these; embedders may
# substitute their own implementations of the section-2 interfaces.
add_library(tormin_backends OBJECT
  ${TM_BACKEND_SOURCES})
build_support_set_c99(tormin_backends)
target_include_directories(tormin_backends PRIVATE ${TM_OPENSSL_INCLUDE})
# Reference backend archive (for api_proof and for embedders that prefer a
# .lib over compiling the .c files).
add_library(tormin_backends_lib STATIC $<TARGET_OBJECTS:tormin_backends>)
build_support_set_c99(tormin_backends_lib)
set_target_properties(tormin_backends_lib PROPERTIES OUTPUT_NAME tormin_backends)
target_include_directories(tormin_backends PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
if(TORMIN_BUILD_CLI)
  add_executable(tormin-cli sources/tormin-cli/main.c $<TARGET_OBJECTS:tormin_backends>)
  build_support_set_c99(tormin-cli)
  target_link_libraries(tormin-cli PRIVATE tormin ${TM_EXT_LIBS})
endif()

# place the OpenSSL DLLs next to all build outputs
if(TM_OPENSSL_RUNTIME_DIR)
  file(GLOB TM_DLLS "${TM_OPENSSL_RUNTIME_DIR}/*.dll")
else()
  set(TM_DLLS "")
endif()
foreach(dll ${TM_DLLS})
  file(COPY ${dll} DESTINATION "${CMAKE_CURRENT_BINARY_DIR}")
endforeach()

set(TORMIN_INSTALL_TARGETS tormin tormin_backends_lib)
if(TORMIN_BUILD_CLI)
  list(APPEND TORMIN_INSTALL_TARGETS tormin-cli)
endif()
install(TARGETS ${TORMIN_INSTALL_TARGETS}
  RUNTIME DESTINATION bin
  LIBRARY DESTINATION lib
  ARCHIVE DESTINATION lib)
install(DIRECTORY include/tormin DESTINATION include
  FILES_MATCHING PATTERN "*.h")
if(TM_DLLS)
  install(FILES ${TM_DLLS} DESTINATION bin)
endif()

if(TORMIN_BUILD_TESTS)
enable_testing()

add_library(tormin_test_backends OBJECT
  tests/support/test_interfaces.c
  sources/tormin-cli/backends/crypto/${TM_CRYPTO}.c)
build_support_set_c99(tormin_test_backends)
target_include_directories(tormin_test_backends PRIVATE
  ${TM_OPENSSL_INCLUDE} ${CMAKE_CURRENT_SOURCE_DIR}/include)

set(TM_MOCKNET_SOURCES
  ${CMAKE_CURRENT_SOURCE_DIR}/tests/support/mocknet_run.c
  ${CMAKE_CURRENT_SOURCE_DIR}/tests/support/mocknet_build.c)

# Pure tests need no interface registration. Crypto tests use the offline
# bundle; socket-dependent suites retain the reference backends.
set(TM_PURE_UNIT_TESTS test_cell test_util test_policy)
set(TM_CRYPTO_UNIT_TESTS
  test_cert test_circuit test_consensus test_crypto test_ntor test_ntor3
  test_ntor3_vec test_pathsel test_rend)
set(TM_REFERENCE_UNIT_TESTS test_channel test_onion)
foreach(n IN LISTS TM_PURE_UNIT_TESTS TM_CRYPTO_UNIT_TESTS TM_REFERENCE_UNIT_TESTS)
  if(n IN_LIST TM_PURE_UNIT_TESTS)
    set(TM_TEST_OBJECTS "")
    set(TM_TEST_DEFINITIONS TORMIN_TEST_NO_INTERFACES=1)
    set(TM_TEST_LIBRARIES "")
    set(TM_TEST_INCLUDE_DIRS "")
  elseif(n IN_LIST TM_CRYPTO_UNIT_TESTS)
    set(TM_TEST_OBJECTS "$<TARGET_OBJECTS:tormin_test_backends>")
    set(TM_TEST_DEFINITIONS TORMIN_TEST_INTERFACES=tormin_interfaces_test)
    set(TM_TEST_LIBRARIES ${TM_OPENSSL_LIBS})
    set(TM_TEST_INCLUDE_DIRS ${TM_OPENSSL_INCLUDE})
  else()
    set(TM_TEST_OBJECTS "$<TARGET_OBJECTS:tormin_backends>")
    set(TM_TEST_DEFINITIONS "")
    set(TM_TEST_LIBRARIES ${TM_EXT_LIBS})
    set(TM_TEST_INCLUDE_DIRS ${TM_OPENSSL_INCLUDE})
  endif()
  add_executable(${n} tests/unit/${n}.c ${TM_TEST_OBJECTS})
  build_support_set_c99(${n})
  if(NOT "${TM_TEST_DEFINITIONS}" STREQUAL "")
    target_compile_definitions(${n} PRIVATE ${TM_TEST_DEFINITIONS})
  endif()
  target_link_libraries(${n} PRIVATE tormin ${TM_TEST_LIBRARIES})
  if(NOT "${TM_TEST_INCLUDE_DIRS}" STREQUAL "")
    target_include_directories(${n} PRIVATE ${TM_TEST_INCLUDE_DIRS})
  endif()
  add_test(NAME ${n} COMMAND ${n} ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures)
  set_tests_properties(${n} PROPERTIES LABELS unit)
  if (n STREQUAL "test_onion")
    target_sources(test_onion PRIVATE ${TM_MOCKNET_SOURCES})
    set_tests_properties(test_onion PROPERTIES TIMEOUT 90)
  endif()
endforeach()

  add_executable(api_proof tests/api_proof/api_proof.c)
  build_support_set_c99(api_proof)
  target_link_libraries(api_proof PRIVATE tormin tormin_backends_lib ${TM_EXT_LIBS})
  add_test(NAME api_proof COMMAND api_proof)
  set_tests_properties(api_proof PROPERTIES LABELS api)

# Integration: localhost mocknet mesh.
add_executable(it_mocknet tests/integ/it_mocknet.c ${TM_MOCKNET_SOURCES} $<TARGET_OBJECTS:tormin_backends>)
build_support_set_c99(it_mocknet)
target_link_libraries(it_mocknet PRIVATE tormin ${TM_EXT_LIBS})
target_include_directories(it_mocknet PRIVATE ${TM_OPENSSL_INCLUDE})
add_test(NAME it_mocknet COMMAND it_mocknet)
set_tests_properties(it_mocknet PROPERTIES LABELS integ TIMEOUT 120)

# Live tests: always compiled; registered with ctest only via -DTORMIN_LIVE=ON.
foreach(n lt_live lt_onion)
  add_executable(${n} tests/live/${n}.c $<TARGET_OBJECTS:tormin_backends>)
  build_support_set_c99(${n})
  target_link_libraries(${n} PRIVATE tormin ${TM_EXT_LIBS})
  target_include_directories(${n} PRIVATE ${TM_OPENSSL_INCLUDE})
  if (TORMIN_LIVE)
    add_test(NAME ${n} COMMAND ${n})
    set_tests_properties(${n} PROPERTIES LABELS live TIMEOUT 1200)
  endif()
endforeach()
endif()

include(cmake/FuzzSupport.cmake)
