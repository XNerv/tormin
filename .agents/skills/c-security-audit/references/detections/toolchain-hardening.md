# Detection family: toolchain-hardening (the free 80%)

## Purpose
Compiler and linker settings enforce more MISRA/CERT rules per dollar than any static-analysis
agent. This family checks that the enforcement layer actually exists in the build files — not in
the docs, not in the CI README, in the flags that run.

## Patterns to look for
- Warning gates in effect: search the real build scripts (`CMakeLists.txt`, `scripts/build*`,
  `Makefile`) for `add_compile_options|W4|Wall|Werror|Wconversion`. Absence IS the finding
  (`mode: absence-is-finding`). Check every lane separately. In this repository
  `scripts/build.cmd` builds the default MSVC Debug configuration (lenient), while
  `scripts/build_audit.cmd` sets `-DTORMIN_HARDEN=ON`, which enables `/W4 /permissive- /sdl
  /guard:cf /WX` (or the GCC/Clang strict flags) in `CMakeLists.txt`. Verify which lane CI
  actually invokes: `scripts/ci.ps1` and the Windows workflow build the default lane, not
  `build_audit.cmd`. An audit lane that never runs is not a gate — report missing CI wiring
  separately from missing flags.
- Platform mitigations: `/guard:cf` + link `/CETCOMPAT` (Windows x64 — relevant wherever a
  hand-written parser dereferences function pointers or writes tables); `_FORTIFY_SOURCE=2` +
  `-fstack-protector-strong` (POSIX). Absence in a release lane = finding (severity medium), in a
  dev-only project = note.
- Sanitizer lane: `fsanitize=address|undefined` present on at least one test CI job; absence = the
  whole alloc + ints + UB families keep regenerating, so report it as one structural finding, not
  per bug.
- Fuzz targets: count parsing entry points from recon (socket read → parse functions), compare to
  harness count (grep `LLVMFuzzerTestOneInput|__AFL|fuzz_`). Gap = finding.
- Compile-commands export (`CMAKE_EXPORT_COMPILE_COMMANDS`) — without it the clang-tidy lane in
  the adapters cannot run; note severity.

## Confirming evidence required
Quote the build file and line where the flag is expected; prove no inherited default supplies it
(documented toolchain defaults vs. actual — run the build dry-run once if permitted; otherwise
state "flag absent from build files" and let phase-4 verification check vendor presets).

## Common false positives
- Flags present in docs but absent from build scripts (docs drift — the doc is the deviation).
- A CMake preset or CI matrix setting the flags elsewhere; trace the variable before confirming
  (`cmake -LA` equivalent in the lane config).
- `/W3` "feels like" warnings enabled for MSVC — it is not enough: `/W4 /permissive-` is the bar;
  `/permissive-` alone at `/W3` still hides conversion/sign warnings.
