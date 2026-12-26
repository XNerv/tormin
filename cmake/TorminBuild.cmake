include_guard(GLOBAL)

get_filename_component(TORMIN_ROOT_DIR "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(TORMIN_HARDEN "strict compiler diagnostics + /WX (audit lane)" OFF)
option(TORMIN_SANITIZE "enable ASan/UBSan on Clang/GNU (audit lane)" OFF)
option(TORMIN_BUILD_CLI "build the tormin command-line application" ON)
option(TORMIN_BUILD_TESTS "build and register the test suites" ON)
option(TORMIN_LIVE "register tests requiring the real Tor network" OFF)

if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
  set(CMAKE_INSTALL_PREFIX "${CMAKE_CURRENT_BINARY_DIR}/artifact" CACHE PATH "" FORCE)
endif()

# Module banners carry UTF-8 punctuation (em-dashes); pin the source charset
# so MSVC never falls back to the system codepage (C4819 / mojibake).
if(MSVC)
  add_compile_options(/utf-8)
endif()

# Audit lane (docs/COMPLIANCE.md): TORMIN_HARDEN=ON enables strict diagnostics
# with warnings-as-errors. The default build keeps its current (lenient)
# settings so unit/live flows are untouched; scripts/build_audit.cmd uses this.
if(TORMIN_HARDEN)
  if(MSVC AND NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
    add_compile_options(/W4 /permissive- /sdl /guard:cf /WX /wd4255 /wd4668 /wd4820
                        /wd4710 /wd4711 /wd5045)
    add_link_options(/guard:cf /CETCOMPAT)
  elseif(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    add_compile_options(-Wall -Wextra -Wconversion -Wsign-conversion -Wvla
                        -Wshadow -Wformat=2 -Werror -D_FORTIFY_SOURCE=2
                        -fstack-protector-strong)
    add_link_options(-fstack-protector-strong)
  endif()
endif()

if(TORMIN_SANITIZE)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
  else()
    message(FATAL_ERROR "TORMIN_SANITIZE requires Clang or GNU")
  endif()
endif()
