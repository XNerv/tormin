# Build inventory

Status: final static inventory of the scoped files. The current CMake source is authoritative. Existing generated build trees predate the latest `CMakeLists.txt`; they are observations only, not proof of the current configure, build, or test result. I made no application source changes. No fresh configure/build/test was run.

## 1. Scope and evidence

Read the root `CMakeLists.txt`, `CMakePresets.json`, all six files under `cmake/`, and the requested scripts. The project is C-only (`project(tormin C)`) and requires CMake 3.20 or newer (`CMakeLists.txt:1-4`). Module inclusion is: `TorminBuild.cmake`, `BuildSupport.cmake`, `PlatformSupport.cmake`, then `TorminBackends.cmake` (which includes `OpenSSLSupport.cmake`), and finally `FuzzSupport.cmake` (`CMakeLists.txt:4-16,203`).

Abbreviations used below:

- `I` = `${CMAKE_CURRENT_SOURCE_DIR}/include` (the repository `include` directory).
- `O` = the provider-selected OpenSSL include directory (`TM_OPENSSL_INCLUDE` after provider selection).
- `B` = `$<TARGET_OBJECTS:tormin_backends>`.
- `TB` = `$<TARGET_OBJECTS:tormin_test_backends>`.
- `M` = `tests/support/mocknet_run.c` and `tests/support/mocknet_build.c`.
- `X` = `TM_OPENSSL_LIBS` (OpenSSL only).
- `E` = `TM_EXT_LIBS` = `X` plus the platform system libraries.

The target table lists explicit target include directories and explicit link libraries. Transitive usage requirements are noted separately; directory-wide compile definitions/options and C99 settings are described below. Generator/toolchain-added standard libraries and flags are not project declarations and are called out separately in the generated-tree section.

## 2. Source manifest

The core source lists are explicit (no source `file(GLOB)`), at `CMakeLists.txt:18-67`:

```text
TORMIN_COMMON (2):       sources/tormin/protocol/common/util.c
                         sources/tormin/protocol/common/net.c
TORMIN_TOR_SPEC (10):    sources/tormin/protocol/tor-spec/cell.c
                         sources/tormin/protocol/tor-spec/relaymsg.c
                         sources/tormin/protocol/tor-spec/channel.c
                         sources/tormin/protocol/tor-spec/tls.c
                         sources/tormin/protocol/tor-spec/cert.c
                         sources/tormin/protocol/tor-spec/crypto.c
                         sources/tormin/protocol/tor-spec/ntor.c
                         sources/tormin/protocol/tor-spec/circuit.c
                         sources/tormin/protocol/tor-spec/build.c
                         sources/tormin/protocol/tor-spec/client.c
TORMIN_DIR_SPEC (8):     sources/tormin/protocol/dir-spec/authcerts.c
                         sources/tormin/protocol/dir-spec/consensus.c
                         sources/tormin/protocol/dir-spec/microdesc.c
                         sources/tormin/protocol/dir-spec/dirhttp.c
                         sources/tormin/protocol/dir-spec/bootstrap.c
                         sources/tormin/protocol/dir-spec/cache.c
                         sources/tormin/protocol/dir-spec/fallback_dirs.c
                         sources/tormin/protocol/dir-spec/policy.c
TORMIN_PATH_SPEC (1):    sources/tormin/protocol/path-spec/pathsel.c
TORMIN_REND_SPEC (3):    sources/tormin/protocol/rend-spec/rend.c
                         sources/tormin/protocol/rend-spec/rend_client.c
                         sources/tormin/protocol/rend-spec/rend_intro.c
TORMIN_EXT_SPEC (1):     sources/tormin/protocol/ext-spec/socks.c
TORMIN_API (1):          sources/tormin/tormin.c
```

Thus `tormin` and `tormin_fuzz` each use the same 26 core source files (2 + 10 + 8 + 1 + 3 + 1 + 1). The backend source list is six files, selected at `cmake/TorminBackends.cmake:74-80`:

```text
sources/tormin-cli/backends/transport/${TM_TRANSPORT}.c
sources/tormin-cli/backends/store/${TM_STORE}.c
sources/tormin-cli/backends/clock/${TM_CLOCK}.c
sources/tormin-cli/backends/crypto/${TM_CRYPTO}.c
sources/tormin-cli/backends/tls/${TM_TLS}.c
sources/tormin-cli/backends/${platform reference source}
```

With the enforced defaults, the six actual backend files are:

```text
Windows: transport/winsock.c  store/fs.c       clock/win.c
         crypto/openssl.c     tls/openssl.c   reference.c
POSIX:   transport/posix.c    store/posix.c   clock/posix.c
         crypto/openssl.c     tls/openssl.c   reference_posix.c
```

All paths above are relative to `sources/tormin-cli/backends/`; the corresponding files were found in the workspace.

The test support sources are `tests/support/test_interfaces.c` plus `sources/tormin-cli/backends/crypto/${TM_CRYPTO}.c` for `tormin_test_backends` (`CMakeLists.txt:124-129`), and the two mocknet files above (`CMakeLists.txt:131-133`). Each unit test has its own `tests/unit/<name>.c`; `test_onion` additionally receives `M` (`CMakeLists.txt:159,170-172`). The API, integration, live, CLI, and fuzz source dependencies are listed in the target table.

## 3. Declared targets, types, dependencies, includes, and links

Generator-provided phony/utility targets (`ALL_BUILD`, `INSTALL`, `RUN_TESTS`, `ZERO_CHECK`, and Ninja phony aliases) are not counted as project targets.

| Target | Type and condition | Sources / object dependencies | Direct include directories | Explicit link libraries |
|---|---|---|---|---|
| `tormin` | `STATIC`, always | All 26 core sources | `I` PUBLIC | None; no `target_link_libraries` call |
| `tormin_backends` | `OBJECT`, always | Six selected backend sources | `O` and `I`, PRIVATE (two calls) | None |
| `tormin_backends_lib` | `STATIC`, always | `B`; output name is `tormin_backends` | None on the archive itself; its objects were compiled with `O`/`I` | None on the archive itself |
| `tormin-cli` | `EXECUTABLE`, only if `TORMIN_BUILD_CLI` | `sources/tormin-cli/main.c` + `B` | No direct call; `I` arrives transitively from `tormin` | `tormin` + `E` |
| `tormin_test_backends` | `OBJECT`, only if `TORMIN_BUILD_TESTS` | `tests/support/test_interfaces.c` + `sources/tormin-cli/backends/crypto/${TM_CRYPTO}.c` | `O` and `I`, PRIVATE | None |
| `test_cell`, `test_util`, `test_policy` | Three `EXECUTABLE`s, only if tests | Each `tests/unit/<name>.c`; no backend objects | No direct call; `I` transitively from `tormin` | `tormin` only |
| `test_cert`, `test_circuit`, `test_consensus`, `test_crypto`, `test_ntor`, `test_ntor3`, `test_ntor3_vec`, `test_pathsel`, `test_rend` | Nine `EXECUTABLE`s, only if tests | Each `tests/unit/<name>.c` + `TB` | `O` PRIVATE; `I` transitively from `tormin` | `tormin` + `X` (not `E`) |
| `test_channel`, `test_onion` | Two `EXECUTABLE`s, only if tests | Each `tests/unit/<name>.c` + `B`; `test_onion` also has `M` | `O` PRIVATE; `I` transitively from `tormin` | `tormin` + `E` |
| `api_proof` | `EXECUTABLE`, only if tests | `tests/api_proof/api_proof.c`; links the backend archive | No direct call; `I` transitively from `tormin` (system OpenSSL imported targets may also contribute `O`) | `tormin` + `tormin_backends_lib` + `E` |
| `it_mocknet` | `EXECUTABLE`, only if tests | `tests/integ/it_mocknet.c` + `M` + `B` | `O` PRIVATE; `I` transitively from `tormin` | `tormin` + `E` |
| `lt_live`, `lt_onion` | Two `EXECUTABLE`s, only if tests | Each `tests/live/<name>.c` + `B` | `O` PRIVATE; `I` transitively from `tormin` | `tormin` + `E` |
| `tormin_fuzz` | `STATIC`, only if `TORMIN_BUILD_FUZZ` | Same 26 core sources as `tormin`; no backend sources | `I` PUBLIC | None explicit |
| `fuzz_util`, `fuzz_consensus`, `fuzz_authkeys`, `fuzz_torcert`, `fuzz_hs_desc`, `fuzz_microdesc` | Six `EXECUTABLE`s, only if fuzz | Each `tests/fuzz/<name>.c` + `tests/fuzz/fuzz_support.c` | No direct call; `I` transitively from `tormin_fuzz` | `tormin_fuzz` only, plus fuzz sanitizer link options |

Evidence for the table: core and backend targets `CMakeLists.txt:69-95`; test backend and unit loop `CMakeLists.txt:124-174`; API/integration/live targets `CMakeLists.txt:176-200`; fuzz targets `cmake/FuzzSupport.cmake:44-69`.

Important include-directory detail: the `I` addition at `CMakeLists.txt:90` is applied to `tormin_backends`, not to `tormin_backends_lib`. Object files used through `$<TARGET_OBJECTS:...>` do not propagate the object library's include usage requirements to the consuming executable; consumers get `I` from their explicit `tormin`/`tormin_fuzz` link. On a system-OpenSSL configuration, imported OpenSSL targets can additionally contribute include directories to consumers that link them.

Every declared project target has `C_STANDARD 99` and `C_STANDARD_REQUIRED YES` through `build_support_set_c99` (`cmake/modules/BuildSupport.cmake:3-6`); `C_EXTENSIONS` is not set to OFF.

Target-count check: the always-present targets are `tormin`, `tormin_backends`, and `tormin_backends_lib` (3). CLI adds 1. Tests add 19 (`tormin_test_backends` + 14 unit executables + `api_proof` + `it_mocknet` + two live executables). Fuzz adds 7 (`tormin_fuzz` + six harnesses). Therefore a tests+CLI, non-fuzz configuration has 23 declared targets; tests+CLI+fuzz has 30; tests-off+CLI-off+fuzz-off has 3.

## 4. Platform and backend selection

`cmake/modules/PlatformSupport.cmake:3-19` selects:

| Platform test | Name | Windows flag | POSIX flag | Backend defaults |
|---|---|---|---|---|
| `WIN32` | `windows` | ON | OFF | transport `winsock`, clock `win`, store `fs`, reference `reference.c` |
| `APPLE` | `macos` | OFF | ON | transport `posix`, clock `posix`, store `posix`, reference `reference_posix.c` |
| `UNIX` | `linux` | OFF | ON | same POSIX defaults |
| anything else | `unknown` | OFF | OFF | configuration later fails as unsupported |

The root adds `_GNU_SOURCE` and `_POSIX_C_SOURCE=200809L` as directory-wide compile definitions on every non-Windows platform, and rejects a platform that is neither Windows nor POSIX (`CMakeLists.txt:8-14`). Although transport/clock/store are cache variables, validation requires exactly the platform defaults; crypto and TLS must both be `openssl`, otherwise configure fails (`cmake/TorminBackends.cmake:10-41`). Thus there is no alternative transport/clock/store/crypto/TLS family implemented by these files.

OpenSSL provider selection (`cmake/TorminBackends.cmake:43-62`):

- Default is `vendored` on Windows and `system` on non-Windows. `TM_OPENSSL_PROVIDER` accepts `vendored` or `system`; any other value fails.
- `TM_OPENSSL_ROOT` defaults to `${TORMIN_ROOT_DIR}/third_party`; `TM_OPENSSL_INCLUDE` is initially cached as `${TORMIN_ROOT_DIR}/third_party/src/openssl-3.2.3/include` (`cmake/TorminBackends.cmake:3-8`).
- Vendored mode requires `${TM_OPENSSL_ROOT}/libssl.lib` and `${TM_OPENSSL_ROOT}/libcrypto.lib`, sets `O` to the supplied include directory, sets `X` to those two absolute `.lib` files, and sets the runtime directory to `${TM_OPENSSL_ROOT}/bin` (`cmake/modules/OpenSSLSupport.cmake:3-16`).
- System mode runs `find_package(OpenSSL REQUIRED)`, sets `O` from `OPENSSL_INCLUDE_DIR`, sets `X` to `OpenSSL::SSL` and `OpenSSL::Crypto`, and leaves the runtime directory empty (`cmake/modules/OpenSSLSupport.cmake:18-23`). The cache entry `TM_OPENSSL_INCLUDE` can still show its initial vendored path; the normal variable used by targets is replaced with the provider-derived value.

System libraries (`cmake/TorminBackends.cmake:64-72`):

- Windows: `ws2_32.lib` and `crypt32.lib`.
- Non-Windows: `find_package(Threads REQUIRED)` and `Threads::Threads`.
- `E` is OpenSSL libraries followed by these system libraries. The core static library itself does not link either set; external dependencies are attached at consumers as shown above.

## 5. Options, global flags, and presets

Options declared by the current source:

| Option | Default | Effect |
|---|---|---|
| `TORMIN_HARDEN` | OFF | Strict diagnostics; MSVC non-Clang gets `/W4 /permissive- /sdl /guard:cf /WX /wd4255 /wd4668 /wd4820 /wd4710 /wd4711 /wd5045`, and link `/guard:cf /CETCOMPAT`; Clang/GNU gets `-Wall -Wextra -Wconversion -Wsign-conversion -Wvla -Wshadow -Wformat=2 -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong`, and link `-fstack-protector-strong` (`cmake/TorminBuild.cmake:7,26-37`). |
| `TORMIN_SANITIZE` | OFF | On Clang/GNU adds `-fsanitize=address,undefined -fno-omit-frame-pointer` to compile options and `-fsanitize=address,undefined` to link options; other compilers fail (`cmake/TorminBuild.cmake:8,39-45`). |
| `TORMIN_BUILD_CLI` | ON | Adds `tormin-cli` and includes it in installation (`CMakeLists.txt:91-95,107-110`). |
| `TORMIN_BUILD_TESTS` | ON | Enables testing and adds the test backend object, 14 unit executables, API proof, mocknet integration, and two live executables (`CMakeLists.txt:121-201`). |
| `TORMIN_LIVE` | OFF | Controls only CTest registration of `lt_live`/`lt_onion`; their executables are still built whenever tests are enabled (`CMakeLists.txt:190-200`). |
| `TORMIN_BUILD_FUZZ` | OFF | Adds `tormin_fuzz` and six libFuzzer executables; requires Clang/GNU and a successful `-fsanitize=fuzzer` compile check (`cmake/FuzzSupport.cmake:3,6-41`). |
| `TORMIN_FUZZ_SANITIZE` | ON | Adds `-fsanitize=address,undefined -fno-omit-frame-pointer` to fuzz core/harness compile options and harness link options; OFF emits a warning and omits those flags (`cmake/FuzzSupport.cmake:4,7-15,51-61`). |

`CMAKE_EXPORT_COMPILE_COMMANDS` is forced ON, and an unchanged default install prefix is forced to `${CMAKE_CURRENT_BINARY_DIR}/artifact` (`cmake/TorminBuild.cmake:5,13-15`). MSVC gets directory-wide `/utf-8` (`cmake/TorminBuild.cmake:17-21`). On non-Windows the two feature-test definitions are directory-wide (`CMakeLists.txt:8-10`).

`CMakePresets.json` defines three configure presets and three corresponding build presets; there are no test or fuzz presets:

| Preset | Generator / configuration | Binary directory | Install prefix | Important cache values |
|---|---|---|---|---|
| `windows-x64-msvc-debug` | Ninja, `CMAKE_BUILD_TYPE=Debug` | `build/windows-x64-msvc-debug/projects/ninja` | `build/windows-x64-msvc-debug/artifact/ninja` | CLI ON, tests ON, harden OFF, live OFF |
| `windows-x64-msvc-audit` | Ninja, `CMAKE_BUILD_TYPE=Debug` | `build/windows-x64-msvc-audit/projects/ninja` | `build/windows-x64-msvc-audit/artifact/ninja` | CLI ON, tests ON, harden ON, live OFF |
| `windows-x64-msvc-vs2022-debug` | Visual Studio 17 2022, x64; build preset configuration Debug | `build/windows-x64-msvc-vs2022-debug/projects/vs2022` | `build/windows-x64-msvc-vs2022-debug/artifact/vs2022` | CLI ON, tests ON, harden OFF, live OFF |

Evidence: `CMakePresets.json:3-61`. The presets do not set fuzz, sanitizer, OpenSSL provider, or backend cache variables, so their defaults apply. All declared preset binary/install paths are below `build/`; CMake does not prevent a user from overriding the install prefix elsewhere.

## 6. Install and runtime-file rules

At `CMakeLists.txt:107-119`:

- Always install `tormin` and `tormin_backends_lib`; append `tormin-cli` only when CLI is enabled.
- `install(TARGETS ...)` uses `RUNTIME DESTINATION bin`, `LIBRARY DESTINATION lib`, and `ARCHIVE DESTINATION lib`. The two static libraries therefore go to `lib`; the CLI executable goes to `bin`.
- Install the `include/tormin` directory under `include`, matching only `*.h`. The current tree contains only `include/tormin/tormin.h`.
- If the OpenSSL provider has a runtime directory, configure-time `file(GLOB .../*.dll)` collects DLLs, copies them into the current binary directory, and installs them into `bin`. Vendored mode uses `third_party/bin`; system mode has no runtime directory and therefore no DLL copy/install rule. The current vendored directory contains `libcrypto-3-x64.dll` and `libssl-3-x64.dll`.
- Object libraries, tests, `tormin_fuzz`, and fuzz harnesses are not installed. There is no install export or package-config rule in the scoped files.

## 7. Test, live, and fuzz integration

With tests enabled, `enable_testing()` is called (`CMakeLists.txt:121-122`).

- The 14 unit tests are `test_cell`, `test_util`, `test_policy` (pure), the nine crypto tests listed above, and `test_channel`/`test_onion` (reference). Every unit test is registered as `add_test(NAME <name> COMMAND <name> ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures)` with label `unit`; `test_onion` has timeout 90 (`CMakeLists.txt:137-174`).
- Pure tests compile with `TORMIN_TEST_NO_INTERFACES=1`; crypto tests compile with `TORMIN_TEST_INTERFACES=tormin_interfaces_test`; reference tests have no test-specific definition (`CMakeLists.txt:142-167`).
- `api_proof` is registered with label `api` and no fixture argument (`CMakeLists.txt:176-180`).
- `it_mocknet` is registered with label `integ` and timeout 120 (`CMakeLists.txt:182-188`).
- `lt_live` and `lt_onion` are always compiled in the tests block, but are registered with label `live` and timeout 1200 only when `TORMIN_LIVE=ON` (`CMakeLists.txt:190-200`). With tests+CLI and live OFF there are 16 registered tests (14 unit + API + integration); live ON makes 18. Fuzz harnesses have no `add_test` registration.

## 8. Scripts and README claims versus source behavior

- `scripts/build.cmd:4-18` locates Visual Studio through `vswhere` or fallback paths, calls `VsDevCmd.bat -arch=amd64`, adds Ninja to `PATH`, and configures/builds only `windows-x64-msvc-debug`. It does not install or run tests.
- `scripts/build_audit.cmd:4-21` does the equivalent for `windows-x64-msvc-audit`, then runs CTest with `-L unit` only. It does not run the API or integration labels.
- `scripts/ci.ps1:16-24,83-99` builds the debug preset, runs unit and integration labels, runs `api_proof` by regex, performs static/format/tidy/skill gates, and optionally runs live tests only after a network probe and a CTest live-registration check. It does not build the audit preset. The unnamed-literal scan prints findings but does not set `$fail` (`scripts/ci.ps1:33-36`); format and tidy gates are conditional on tools being present (`scripts/ci.ps1:43-67`).
- `scripts/run_live.ps1:3-28` accepts `live` or `onion`, defaults to the debug build directory, builds the debug preset if the executable is missing, prepends `third_party/bin` to `PATH`, and directly executes `lt_<scenario>.exe` (optionally with `-v`). It does not set `TORMIN_LIVE=ON` and does not use CTest. Therefore live binaries can be run directly even though the default CTest profile does not register them.
- `scripts/README.md:3-47` accurately matches the three preset names and declared binary/install paths, and the documented CTest commands correspond to the labels above. Its statement that live tests require `TORMIN_LIVE=ON` is true for CTest registration, not for direct execution of the already-built binaries. Its portability/pass claims (`scripts/README.md:67-74`) and the statement that all generated files stay below `build/` are documentation claims, not results established by this inventory; the presets alone do not enforce the latter for arbitrary overrides.

## 9. Generated build-tree observations (historical only)

These observations are retained to avoid mistaking stale output for current behavior:

- The existing audit Ninja cache records Windows/vendored defaults, CLI/tests ON, harden ON, fuzz/sanitize OFF, and live OFF (`build/windows-x64-msvc-audit/projects/ninja/CMakeCache.txt:179-216`). Its generated install script installs `tormin.lib`, `tormin_backends.lib`, `tormin-cli.exe`, the header directory, and the two vendored DLLs (`build/windows-x64-msvc-audit/projects/ninja/cmake_install.cmake:35-55`).
- Its generated CTest file lists the 14 unit tests plus `api_proof` and `it_mocknet`, with no live tests (`build/windows-x64-msvc-audit/projects/ninja/CTestTestfile.cmake:7-38`). This is registration evidence, not a test-result record.
- The existing Visual Studio solution contains 23 declared project entries plus `ALL_BUILD`, `INSTALL`, `RUN_TESTS`, and `ZERO_CHECK` (`build/windows-x64-msvc-vs2022-debug/projects/vs2022/tormin.sln:47-193`), consistent with a tests+CLI, fuzz-off snapshot.
- The existing `clang-fuzz-local` cache records POSIX/system OpenSSL, CLI OFF, tests OFF, fuzz ON (`build/clang-fuzz-local/CMakeCache.txt:223-263`); its Ninja file contains `tormin_fuzz` and the six fuzz executables (`build/clang-fuzz-local/build.ninja:710,757-1012,1102`). This is a non-preset historical snapshot, not evidence that the Windows presets enable fuzz.
- Generated link lines can contain environment-specific libraries not declared by the project: the MSVC Ninja snapshot includes the usual MSVC standard libraries after the explicit libraries (`build/windows-x64-msvc-audit/projects/ninja/build.ninja:394-397`), and the clang-fuzz cache sets `CMAKE_C_STANDARD_LIBRARIES=-lz -lzstd` (`build/clang-fuzz-local/CMakeCache.txt:55`), which appears in fuzz link lines. These are generator/toolchain observations, not additional project target dependencies.
- The existing debug Ninja tree is not reliable for the current source: its pure-test link rules include reference backend objects (for example `build/windows-x64-msvc-debug/projects/ninja/build.ninja:431`), contrary to current `CMakeLists.txt:143-147,159`, and its CTest backtrace points to old line 136 while the current unit `add_test` is line 168. The parent has confirmed generated trees predate the latest CMakeLists.txt.

## 10. Remaining uncertainties / completion check

- All target declarations and source/object dependency groups in the scoped CMake files are accounted for above. No additional project target declarations were found.
- No fresh configure, compile, link, install, or test execution was performed. Compiler availability, actual OpenSSL discovery on another host, libFuzzer support, runtime behavior, and README portability/pass claims remain unverified.
- The generated trees are historical and internally inconsistent with the latest CMakeLists.txt; they must not be used to override the current source inventory.
