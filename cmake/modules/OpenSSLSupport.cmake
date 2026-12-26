include_guard(GLOBAL)

function(openssl_support_use_vendored root include_dir)
  if(NOT EXISTS "${root}/libssl.lib")
    message(FATAL_ERROR "Vendored OpenSSL libssl.lib not found under ${root}")
  endif()
  if(NOT EXISTS "${root}/libcrypto.lib")
    message(FATAL_ERROR "Vendored OpenSSL libcrypto.lib not found under ${root}")
  endif()

  set(OPENSSL_SUPPORT_INCLUDE_DIR "${include_dir}" PARENT_SCOPE)
  set(OPENSSL_SUPPORT_LIBRARIES
    "${root}/libssl.lib"
    "${root}/libcrypto.lib" PARENT_SCOPE)
  set(OPENSSL_SUPPORT_RUNTIME_DIR "${root}/bin" PARENT_SCOPE)
endfunction()

function(openssl_support_use_system)
  find_package(OpenSSL REQUIRED)
  set(OPENSSL_SUPPORT_INCLUDE_DIR "${OPENSSL_INCLUDE_DIR}" PARENT_SCOPE)
  set(OPENSSL_SUPPORT_LIBRARIES OpenSSL::SSL OpenSSL::Crypto PARENT_SCOPE)
  set(OPENSSL_SUPPORT_RUNTIME_DIR "" PARENT_SCOPE)
endfunction()
