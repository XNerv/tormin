# Repository structure and CMake build architecture

## 1. Scope and source of truth

The inventory below is based on the current first-party tracked files and the current CMake declarations. `third_party/`, `build/`, `docs/torspec/`, `.agents/`, and the generated documentation artifacts are summarized separately rather than treated as application source.

The hierarchical inventory is in [`repository-tree.txt`](../reports/repository-tree.txt). It contains 190 tracked first-party files, including tests, fixtures, scripts, documentation and diagnostic tools. The root also contained `smoke.obj` and `vc140.pdb` in the initial directory listing; they are generated/untracked observations, not tracked source files.

## 2. Directory purposes

| Path | Purpose and classification |
|---|---|
| `CMakeLists.txt`, `CMakePresets.json` | Root target/source manifest and three Windows configure/build presets. |
| `cmake/` | Build options, platform/backend selection, OpenSSL provider support, C99 helper and optional fuzz support. |
| `include/tormin/tormin.h` | Sole public API and the five backend interface tables. Other headers are private/internal. |
| `sources/tormin/tormin.c` | Public facade and opaque-handle adapters. |
| `sources/tormin/protocol/common/` | Wire constants, buffers/parsers, backend registry and socket seam. |
| `sources/tormin/protocol/tor-spec/` | Cells, relay messages, TLS/certificates, crypto, ntor, channels, circuits, builder and regular client. |
| `sources/tormin/protocol/dir-spec/` | Authority keys, consensus, microdescriptors, HTTP/cache, bootstrap, fallback directories and exit policy. |
| `sources/tormin/protocol/path-spec/` | Guard/middle/exit path selection. |
| `sources/tormin/protocol/rend-spec/` | v3 onion addresses, descriptors, introduction, rendezvous and end-to-end client engine. |
| `sources/tormin/protocol/ext-spec/` | SOCKS5 front-end. |
| `sources/tormin-cli/` | CLI entry point and selected reference backends for transport, clock, store, crypto and TLS. |
| `tests/unit/` | Fourteen unit-test executables' sources. |
| `tests/api_proof/` | Public-header/API registration and transport-init proof. |
| `tests/integ/` | Localhost mocknet integration scenario. |
| `tests/live/` | Opt-in real Tor and onion scenarios; compiled with tests but registered only with `TORMIN_LIVE=ON`. |
| `tests/support/` | Mocknet mesh, test interfaces and platform compatibility. |
| `tests/fuzz/` | Six libFuzzer harnesses, support code, corpora, dictionaries and Python runner. |
| `tests/fixtures/` | Consensus and authority-key fixtures. |
| `docs/` | Design, specification map, ADRs, compliance, running evidence, Doxygen configuration and screens. |
| `docs/architecture/` | Source-derived architecture analysis and component catalog. |
| `docs/diagrams/` | Mermaid diagram sources. |
| `docs/reports/` | Validation and detailed analysis reports. |
| `docs/torspec/` | Read-only vendored Tor specifications; external reference material. |
| `scripts/` | Build, audit, CI and live-run scripts. |
| `tools/` | Standalone diagnostic/smoke probes and header-generation utility; not normal product targets. |
| `.github/workflows/` | Windows build/test, BARR-C/format and Clang sanitizer/fuzz CI lanes. |
| `third_party/` | Vendored OpenSSL 3.2.3; external dependency, including headers, `.lib` files and Windows DLLs. |
| `build/` | Generated CMake profiles and artifacts; not source. Existing trees are historical/stale relative to the latest root CMake file. |
| `.agents/` | Repository audit skill/tooling; not product runtime code. |
| `docs/reports/scripts/` | Supporting analysis scripts and data. |

## 3. CMake module responsibilities

| Module | Verified responsibility |
|---|---|
| `cmake/TorminBuild.cmake` | Declares hardening, sanitizer, CLI, tests and live options; sets compile/link flags and default install prefix. |
| `cmake/modules/BuildSupport.cmake` | Sets `C_STANDARD 99` and `C_STANDARD_REQUIRED YES` on each declared target; does not set `C_EXTENSIONS=OFF`. |
| `cmake/modules/PlatformSupport.cmake` | Distinguishes Windows, macOS, Linux/POSIX and unsupported platforms. |
| `cmake/TorminBackends.cmake` | Selects the six backend sources and validates platform families; selects OpenSSL provider and system libraries. |
| `cmake/modules/OpenSSLSupport.cmake` | Implements vendored `.lib`/include/DLL selection or `find_package(OpenSSL REQUIRED)`. |
| `cmake/FuzzSupport.cmake` | Optionally builds instrumented `tormin_fuzz` and six libFuzzer executables. |

The root requires CMake 3.20 or newer and declares `project(tormin C)`. Non-Windows builds add `_GNU_SOURCE` and `_POSIX_C_SOURCE=200809L`; unsupported platforms fail configuration. MSVC receives `/utf-8`.

## 4. Actual target inventory

Generator utility/phony targets (`ALL_BUILD`, `ZERO_CHECK`, `RUN_TESTS`, `INSTALL`, and Ninja aliases) are not counted as project targets.

Abbreviations:

- **I** = repository `include` directory.
- **O** = provider-selected OpenSSL include directory.
- **B** = `$<TARGET_OBJECTS:tormin_backends>`.
- **TB** = `$<TARGET_OBJECTS:tormin_test_backends>`.
- **M** = `tests/support/mocknet_run.c` and `tests/support/mocknet_build.c`.
- **X** = `${TM_OPENSSL_LIBS}`.
- **E** = `${TM_EXT_LIBS}` = X plus platform system libraries.

| Target(s) | Type and condition | Sources / object dependencies | Include and link rules |
|---|---|---|---|
| `tormin` | STATIC, always | All 26 explicitly listed core sources: common 2, tor-spec 10, dir-spec 8, path-spec 1, rend-spec 3, ext-spec 1, API facade 1 | `I` PUBLIC; no explicit link libraries. |
| `tormin_backends` | OBJECT, always | Six selected backend sources: transport, store, clock, crypto, TLS and platform reference aggregate | `O` and `I` PRIVATE on the object target. |
| `tormin_backends_lib` | STATIC, always | B; output name `tormin_backends` | Archive has no separate include call; its objects were compiled with O/I. |
| `tormin-cli` | EXECUTABLE, `TORMIN_BUILD_CLI=ON` | `sources/tormin-cli/main.c` + B | Links `tormin` + E; I arrives transitively from `tormin`. |
| `tormin_test_backends` | OBJECT, tests enabled | `tests/support/test_interfaces.c` + `sources/tormin-cli/backends/crypto/${TM_CRYPTO}.c` | O and I PRIVATE. |
| `test_cell`, `test_util`, `test_policy` | Three EXECUTABLEs, tests enabled | Each unit source; no backend objects | Compile `TORMIN_TEST_NO_INTERFACES=1`; link `tormin` only. |
| `test_cert`, `test_circuit`, `test_consensus`, `test_crypto`, `test_ntor`, `test_ntor3`, `test_ntor3_vec`, `test_pathsel`, `test_rend` | Nine EXECUTABLEs, tests enabled | Each unit source + TB | Compile `TORMIN_TEST_INTERFACES=tormin_interfaces_test`; O PRIVATE; link `tormin` + X, not E. |
| `test_channel`, `test_onion` | Two EXECUTABLEs, tests enabled | Each unit source + B; `test_onion` also has M | O PRIVATE; link `tormin` + E; `test_onion` timeout 90. |
| `api_proof` | EXECUTABLE, tests enabled | `tests/api_proof/api_proof.c` | Links `tormin` + `tormin_backends_lib` + E. |
| `it_mocknet` | EXECUTABLE, tests enabled | `tests/integ/it_mocknet.c` + M + B | O PRIVATE; links `tormin` + E; CTest label `integ`, timeout 120. |
| `lt_live`, `lt_onion` | Two EXECUTABLEs, tests enabled | Each live source + B | O PRIVATE; links `tormin` + E; registered as `live` only with `TORMIN_LIVE=ON`, timeout 1200. |
| `tormin_fuzz` | STATIC, `TORMIN_BUILD_FUZZ=ON` | Same 26 core sources as `tormin`; no backend sources | I PUBLIC; fuzzer-no-link and optional sanitizer compile flags. |
| `fuzz_util`, `fuzz_consensus`, `fuzz_authkeys`, `fuzz_torcert`, `fuzz_hs_desc`, `fuzz_microdesc` | Six EXECUTABLEs, fuzz enabled | Each harness source + `tests/fuzz/fuzz_support.c` | Links `tormin_fuzz`; fuzzer and optional sanitizer link options; no `add_test`. |

**Target counts:** base = 3; CLI adds 1; tests add 19 (test backend object + 14 unit executables + API proof + mocknet + two live executables); fuzz adds 7 (library + six harnesses). Therefore tests+CLI without fuzz = **23 declared targets**, with fuzz = **30**, and base-only = **3**.

All declared project targets request C99 through `build_support_set_c99`. Object-library include usage requirements do not propagate through `$<TARGET_OBJECTS:...>`; consumers receive I from their explicit core link. The `target_include_directories` call at `CMakeLists.txt:90` belongs to `tormin_backends`, not to `tormin_backends_lib`.

## 5. Platform, backend and external dependencies

| Platform | Transport | Clock | Store | Reference aggregate | OpenSSL default |
|---|---|---|---|---|---|
| Windows (`WIN32`) | `winsock` | `win` | `fs` | `reference.c` | vendored |
| macOS / Linux (`APPLE` / `UNIX`) | `posix` | `posix` | `posix` | `reference_posix.c` | system |

Validation permits only the platform's required transport/clock/store family and currently requires both crypto and TLS to be `openssl`. Other values fail configuration.

- **Vendored Windows provider:** requires `third_party/libssl.lib` and `third_party/libcrypto.lib`; headers come from `third_party/src/openssl-3.2.3/include`; runtime directory is `third_party/bin`.
- **System provider:** uses `find_package(OpenSSL REQUIRED)`, `OPENSSL_INCLUDE_DIR`, `OpenSSL::SSL` and `OpenSSL::Crypto`; no runtime DLL directory is supplied by this module.
- **Windows system libraries:** `ws2_32.lib` and `crypt32.lib`.
- **POSIX system libraries:** `find_package(Threads REQUIRED)` and `Threads::Threads`. This is a link dependency; product sources do not create worker threads.
- **Core boundary:** the static `tormin` library itself does not link OpenSSL or OS libraries. External dependencies attach at CLI/test consumers through E or X.

## 6. Options and presets

| Option | Default | Effect |
|---|---|---|
| `TORMIN_HARDEN` | OFF | Strict diagnostics/warnings-as-errors and platform hardening flags. |
| `TORMIN_SANITIZE` | OFF | Clang/GNU ASan/UBSan compile flags `-fsanitize=address,undefined -fno-omit-frame-pointer`; link flags are `-fsanitize=address,undefined`. Other compilers fail. |
| `TORMIN_BUILD_CLI` | ON | Adds and installs `tormin-cli`. |
| `TORMIN_BUILD_TESTS` | ON | Enables testing and the test targets described above. |
| `TORMIN_LIVE` | OFF | Controls CTest registration of `lt_live`/`lt_onion`, not whether their executables are compiled. |
| `TORMIN_BUILD_FUZZ` | OFF | Adds `tormin_fuzz` and six libFuzzer harnesses after compiler/libFuzzer probes. |
| `TORMIN_FUZZ_SANITIZE` | ON | Adds ASan/UBSan to fuzz core/harness compile and harness link options; OFF emits a warning. |

`CMAKE_EXPORT_COMPILE_COMMANDS` is forced ON. An unchanged default install prefix is forced to `${CMAKE_CURRENT_BINARY_DIR}/artifact`.

| Preset | Generator / configuration | Binary directory | Important values |
|---|---|---|---|
| `windows-x64-msvc-debug` | Ninja, Debug | `build/windows-x64-msvc-debug/projects/ninja` | CLI/tests ON; harden/live OFF. |
| `windows-x64-msvc-audit` | Ninja, Debug | `build/windows-x64-msvc-audit/projects/ninja` | CLI/tests ON; harden ON; live OFF. |
| `windows-x64-msvc-vs2022-debug` | Visual Studio 17 2022, x64; Debug build preset | `build/windows-x64-msvc-vs2022-debug/projects/vs2022` | CLI/tests ON; harden/live OFF. |

Each preset has a corresponding build preset. There are no test or fuzz presets. Presets do not select fuzz, sanitizer, OpenSSL provider or backend cache variables, so their defaults apply.

## 7. Install and runtime files

- Always install `tormin` and `tormin_backends_lib`; append `tormin-cli` when CLI is enabled.
- `RUNTIME` goes to `bin`, `LIBRARY` and `ARCHIVE` to `lib`; the two static libraries therefore go to `lib` and the CLI to `bin`.
- Install `include/tormin` under `include`, matching `*.h`; the current public tree contains `tormin.h`.
- If the provider has a runtime directory, configure-time `file(GLOB .../*.dll)` collects DLLs, copies them into the current binary directory and installs them into `bin`. System mode has no such runtime directory.
- Object libraries, tests, `tormin_fuzz` and fuzz harnesses are not installed. No install export or package-config rule was found in the scoped files.

## 8. Tests, scripts and CI

With tests enabled, CTest registration is:

- 14 unit tests with label `unit` and the fixtures argument.
- `api_proof` with label `api`; it checks version, registration and transport initialization only.
- `it_mocknet` with label `integ` and timeout 120.
- `lt_live` and `lt_onion` with label `live` and timeout 1200 only when `TORMIN_LIVE=ON`.

Thus live OFF registers 16 tests (14 unit + API + integration); live ON registers 18. Fuzz harnesses are not registered with CTest.

Scripts have different scopes:

- `scripts/build.cmd` configures/builds only the debug Windows preset.
- `scripts/build_audit.cmd` builds the audit preset and runs only the unit label.
- `scripts/ci.ps1` builds debug, runs unit/integration/API and static gates, and optionally runs registered live tests after its network/registration checks.
- `scripts/run_live.ps1` directly executes `lt_<scenario>.exe`; it does not set `TORMIN_LIVE=ON` or use CTest. Live registration is required for CTest, not for direct executable launch.

CI workflows cover Windows build/unit/mocknet/API/audit, Ubuntu static/format checks, and Clang ASan/UBSan plus libFuzzer lanes. These are declarations, not results from this analysis run.

## 9. Generated-tree caveat and validation boundary

The existing generated trees are not authoritative for the current source. During analysis, `CMakeLists.txt` had a later modification time (26 Dec 2026 17:05:56) than the debug Ninja `build.ninja` (26 Dec 2026 11:42:15). The debug Ninja rules also contain reference backend objects for pure tests, contrary to the current `CMakeLists.txt`, and old CTest line metadata. The Visual Studio solution and other caches are retained only as historical snapshots of target names/configuration.

A fresh configure/build/install/test was not run: `cmake` was not available on the current shell PATH, and no live Tor network test was performed. Compiler, OpenSSL discovery, libFuzzer support and runtime behavior on another host remain **U**. The current source inventory and the mechanical include graph are the basis of the diagrams; no test-pass claim is made.

## 10. Reproducible analysis artifacts

- `../reports/scripts/include_graph.py` and `../reports/include-graph.json`: 98 first-party C/header files scanned, 302 resolved include edges, zero unresolved quoted includes.
- `../reports/build-inventory.md`: detailed target/source dependency evidence.
- `../reports/protocol-execution.md`: detailed protocol ownership and execution evidence.
- `../reports/cli-backends-tests.md`: CLI, backend and test evidence.
- `../reports/scripts/repository_tree.py`: hierarchical first-party tree generator.
