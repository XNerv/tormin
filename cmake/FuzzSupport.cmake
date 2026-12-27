include_guard(GLOBAL)

option(TORMIN_BUILD_FUZZ "build libFuzzer parser harnesses" OFF)
option(TORMIN_FUZZ_SANITIZE "enable ASan/UBSan in libFuzzer harnesses" ON)

if(TORMIN_BUILD_FUZZ)
  if(TORMIN_FUZZ_SANITIZE)
    set(TORMIN_FUZZ_SANITIZER_FLAGS
      -fsanitize=address,undefined -fno-omit-frame-pointer)
  else()
    set(TORMIN_FUZZ_SANITIZER_FLAGS "")
    message(WARNING
      "TORMIN_FUZZ_SANITIZE=OFF provides coverage guidance only; "
      "ASan/UBSan findings will not be detected")
  endif()

  if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    message(FATAL_ERROR
      "TORMIN_BUILD_FUZZ requires Clang or GNU with libFuzzer "
      "(-fsanitize=fuzzer)")
  endif()

  include(CheckCSourceCompiles)
  set(TORMIN_FUZZ_SAVED_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS}")
  set(CMAKE_REQUIRED_FLAGS
    "${CMAKE_REQUIRED_FLAGS} -fsanitize=fuzzer")
  check_c_source_compiles("
#include <stddef.h>
#include <stdint.h>
int LLVMFuzzerTestOneInput (const uint8_t * data, size_t size)
{
    (void) data;
    (void) size;
    return 0;
}
" TORMIN_FUZZ_LIBFUZZER_SUPPORTED)
  set(CMAKE_REQUIRED_FLAGS "${TORMIN_FUZZ_SAVED_REQUIRED_FLAGS}")
  if(NOT TORMIN_FUZZ_LIBFUZZER_SUPPORTED)
    message(FATAL_ERROR
      "TORMIN_BUILD_FUZZ requires libFuzzer support (-fsanitize=fuzzer)")
  endif()

  # Instrument a separate core so normal targets keep their original flags.
  add_library(tormin_fuzz STATIC
    ${TORMIN_COMMON} ${TORMIN_TOR_SPEC} ${TORMIN_DIR_SPEC}
    ${TORMIN_PATH_SPEC} ${TORMIN_REND_SPEC} ${TORMIN_EXT_SPEC}
    ${TORMIN_API})
  build_support_set_c99(tormin_fuzz)
  target_include_directories(tormin_fuzz PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include)
  target_compile_options(tormin_fuzz PRIVATE
    -fsanitize=fuzzer-no-link ${TORMIN_FUZZ_SANITIZER_FLAGS})

  function(tormin_add_fuzzer target source)
    add_executable(${target} ${source} tests/fuzz/fuzz_support.c)
    build_support_set_c99(${target})
    target_link_libraries(${target} PRIVATE tormin_fuzz)
    target_compile_options(${target} PRIVATE
      -fsanitize=fuzzer-no-link ${TORMIN_FUZZ_SANITIZER_FLAGS})
    target_link_options(${target} PRIVATE
      -fsanitize=fuzzer ${TORMIN_FUZZ_SANITIZER_FLAGS})
  endfunction()

  tormin_add_fuzzer(fuzz_util tests/fuzz/fuzz_util.c)
  tormin_add_fuzzer(fuzz_consensus tests/fuzz/fuzz_consensus.c)
  tormin_add_fuzzer(fuzz_authkeys tests/fuzz/fuzz_authkeys.c)
  tormin_add_fuzzer(fuzz_torcert tests/fuzz/fuzz_torcert.c)
  tormin_add_fuzzer(fuzz_hs_desc tests/fuzz/fuzz_hs_desc.c)
  tormin_add_fuzzer(fuzz_microdesc tests/fuzz/fuzz_microdesc.c)
endif()
