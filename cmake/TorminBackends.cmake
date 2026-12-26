include_guard(GLOBAL)

if(NOT DEFINED TORMIN_ROOT_DIR)
  get_filename_component(TORMIN_ROOT_DIR "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)
endif()

set(TM_OPENSSL_ROOT "${TORMIN_ROOT_DIR}/third_party" CACHE PATH "")
set(TM_OPENSSL_INCLUDE "${TORMIN_ROOT_DIR}/third_party/src/openssl-3.2.3/include" CACHE PATH "")

if(PLATFORM_SUPPORT_IS_WINDOWS)
  set(_tormin_transport_default winsock)
  set(_tormin_clock_default win)
  set(_tormin_store_default fs)
  set(_tormin_reference_source reference.c)
else()
  set(_tormin_transport_default posix)
  set(_tormin_clock_default posix)
  set(_tormin_store_default posix)
  set(_tormin_reference_source reference_posix.c)
endif()

set(TM_TRANSPORT "${_tormin_transport_default}" CACHE STRING "transport backend family")
set(TM_CLOCK "${_tormin_clock_default}" CACHE STRING "clock backend family")
set(TM_STORE "${_tormin_store_default}" CACHE STRING "store backend family")
set(TM_CRYPTO openssl CACHE STRING "crypto backend family")
set(TM_TLS openssl CACHE STRING "TLS backend family")

if(PLATFORM_SUPPORT_IS_WINDOWS)
  if(NOT TM_TRANSPORT STREQUAL "winsock" OR NOT TM_CLOCK STREQUAL "win" OR
     NOT TM_STORE STREQUAL "fs")
    message(FATAL_ERROR "Windows requires winsock, win, and fs backends")
  endif()
else()
  if(NOT TM_TRANSPORT STREQUAL "posix" OR NOT TM_CLOCK STREQUAL "posix" OR
     NOT TM_STORE STREQUAL "posix")
    message(FATAL_ERROR "POSIX requires posix transport, clock, and store backends")
  endif()
endif()
if(NOT TM_CRYPTO STREQUAL "openssl" OR NOT TM_TLS STREQUAL "openssl")
  message(FATAL_ERROR "This toolchain currently requires OpenSSL crypto and TLS")
endif()

if(PLATFORM_SUPPORT_IS_WINDOWS)
  set(_tormin_openssl_default vendored)
else()
  set(_tormin_openssl_default system)
endif()
set(TM_OPENSSL_PROVIDER "${_tormin_openssl_default}" CACHE STRING "OpenSSL provider: vendored or system")
set_property(CACHE TM_OPENSSL_PROVIDER PROPERTY STRINGS vendored system)

include("${CMAKE_CURRENT_LIST_DIR}/modules/OpenSSLSupport.cmake")
if(TM_OPENSSL_PROVIDER STREQUAL "vendored")
  openssl_support_use_vendored("${TM_OPENSSL_ROOT}" "${TM_OPENSSL_INCLUDE}")
elseif(TM_OPENSSL_PROVIDER STREQUAL "system")
  openssl_support_use_system()
else()
  message(FATAL_ERROR "Unknown TM_OPENSSL_PROVIDER: ${TM_OPENSSL_PROVIDER}")
endif()

set(TM_OPENSSL_INCLUDE "${OPENSSL_SUPPORT_INCLUDE_DIR}")
set(TM_OPENSSL_LIBS ${OPENSSL_SUPPORT_LIBRARIES})
set(TM_OPENSSL_RUNTIME_DIR "${OPENSSL_SUPPORT_RUNTIME_DIR}")

# External link deps attach at consumers (CLI and tests): the tormin library
# itself resolves nothing but its own objects (ADR-013).
if(PLATFORM_SUPPORT_IS_WINDOWS)
  set(TM_SYSTEM_LIBS ws2_32.lib crypt32.lib)
else()
  find_package(Threads REQUIRED)
  set(TM_SYSTEM_LIBS Threads::Threads)
endif()
set(TM_EXT_LIBS ${TM_OPENSSL_LIBS} ${TM_SYSTEM_LIBS})

set(TM_BACKEND_SOURCES
  ${TORMIN_ROOT_DIR}/sources/tormin-cli/backends/transport/${TM_TRANSPORT}.c
  ${TORMIN_ROOT_DIR}/sources/tormin-cli/backends/store/${TM_STORE}.c
  ${TORMIN_ROOT_DIR}/sources/tormin-cli/backends/clock/${TM_CLOCK}.c
  ${TORMIN_ROOT_DIR}/sources/tormin-cli/backends/crypto/${TM_CRYPTO}.c
  ${TORMIN_ROOT_DIR}/sources/tormin-cli/backends/tls/${TM_TLS}.c
  ${TORMIN_ROOT_DIR}/sources/tormin-cli/backends/${_tormin_reference_source})
