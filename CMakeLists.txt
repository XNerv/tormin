cmake_minimum_required(VERSION 3.20)
project(tormin C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

if (NOT WIN32)
  message(FATAL_ERROR "tormin: Windows x64 support in this snapshot")
endif()

set(TM_OPENSSL_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/third_party" CACHE PATH "")
set(TM_OPENSSL_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/third_party/src/openssl-3.2.3/include" CACHE PATH "")

file(GLOB_RECURSE TORMIN_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/*.c")
list(REMOVE_ITEM TORMIN_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/app/main.c")
add_library(torminlib STATIC ${TORMIN_SOURCES})
# Public surface is include/tormin/tormin.h ONLY; protocol internals live in
# src/internal/tormin/ and are visible to the library and to tests, never to
# consumers of the installed header.
target_include_directories(torminlib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/internal ${TM_OPENSSL_INCLUDE})
target_link_libraries(torminlib PUBLIC
  "${TM_OPENSSL_ROOT}/libssl.lib" "${TM_OPENSSL_ROOT}/libcrypto.lib" ws2_32.lib crypt32.lib)

if (EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/main.c")
  add_executable(tormin src/app/main.c)
  target_link_libraries(tormin PRIVATE torminlib)
else()
  set(TORMIN_EXE torminlib)
endif()

# place the OpenSSL DLLs next to all build outputs
file(GLOB TM_DLLS "${TM_OPENSSL_ROOT}/bin/*.dll")
foreach(dll ${TM_DLLS})
  file(COPY ${dll} DESTINATION "${CMAKE_CURRENT_BINARY_DIR}")
endforeach()

enable_testing()
file(GLOB UNIT_TESTS tests/unit/test_*.c)
foreach(t ${UNIT_TESTS})
  get_filename_component(n ${t} NAME_WE)
  add_executable(${n} ${t})
  target_link_libraries(${n} PRIVATE torminlib)
  target_include_directories(${n} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests ${CMAKE_CURRENT_SOURCE_DIR}/src/internal ${TM_OPENSSL_INCLUDE})
  add_test(NAME ${n} COMMAND ${n} ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures)
  set_tests_properties(${n} PROPERTIES LABELS unit)
  if (n STREQUAL "test_onion")
    # the onion-service fetch scenarios drive the mock network, so the unit test
    # links the same support sources it_mocknet uses (localhost sockets only,
    # never the Tor network) and gets a bounded timeout
    target_sources(test_onion PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/support/mocknet_run.c
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/support/mocknet_build.c)
    target_include_directories(test_onion PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests/support)
    set_tests_properties(test_onion PROPERTIES TIMEOUT 90)
  endif()
endforeach()

option(TORMIN_LIVE "registrar testes que exigem rede Tor real (lt_live) no ctest" OFF)
foreach(kind tests/integ/it_mocknet.c tests/live/lt_live.c tests/live/lt_onion.c)
  if (EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${kind}")
    get_filename_component(n ${kind} NAME_WE)
    add_executable(${n} ${kind})
      if(n STREQUAL "it_mocknet")
        target_sources(it_mocknet PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests/support/mocknet_run.c ${CMAKE_CURRENT_SOURCE_DIR}/tests/support/mocknet_build.c)
        target_include_directories(it_mocknet PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests/support)
      endif()
    target_link_libraries(${n} PRIVATE torminlib)
    target_include_directories(${n} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests ${CMAKE_CURRENT_SOURCE_DIR}/src/internal ${TM_OPENSSL_INCLUDE})
    if (kind MATCHES "/live/" AND NOT TORMIN_LIVE)
      # lt_live is always compiled; register with ctest only via -DTORMIN_LIVE=ON
      continue()
    endif()
    add_test(NAME ${n} COMMAND ${n})
    if (n STREQUAL "it_mocknet")
      set_tests_properties(${n} PROPERTIES LABELS integ TIMEOUT 120)
    else()
      set_tests_properties(${n} PROPERTIES LABELS live TIMEOUT 1200)
    endif()
  endif()
endforeach()
