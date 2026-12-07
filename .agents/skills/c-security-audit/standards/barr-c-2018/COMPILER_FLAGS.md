# BARR-C:2018 recommended compiler gates

The cheapest, most reliable enforcement is the compiler itself. These flags
implement rules that neither clang-format nor clang-tidy can.

## GCC / Clang

    # Rule 1.1: C99 baseline; pin it so the dialect cannot float with the
    # toolchain (newer GCC releases default to a GNU dialect of C23).
    -std=c99
    -Werror=implicit-function-declaration

    -Wall -Wextra
    -Werror=parentheses       # 8.6 suspicious assignment (note: an extra ()
                              # suppresses it by design; constant-on-the-left
                              # remains the primary defense)
    -Wfloat-equal             # 5.4.b.iv no float equality tests
    -Wsign-compare            # 5.3.c signed/unsigned mixing (in -Wall)
    -Wshadow
    -Wundef
    -Wswitch-default          # 8.3.b default required
    -Wimplicit-fallthrough    # 8.3.c commented fall-throughs
    -Wvla

## MSVC (cl.exe)

Project-local translation (not upstream kit text): tormin builds on Windows
x64, so the same gates need an MSVC mapping. Cross-referenced against the
audit lane (`CMakeLists.txt`, `TORMIN_HARDEN=ON` → `/W4 /permissive- /sdl
/WX /guard:cf`, link `/guard:cf /CETCOMPAT`). Warning numbers are as of
VS 2022; `/we` = treat as error, consistent with `/WX`.

| BARR rule | GCC/Clang | MSVC | In this repo's hardened lane |
|---|---|---|---|
| 1.1 C99 baseline | `-std=c99` | no `/std:c99` exists; `/std:c11` is the superset default | `CMAKE_C_STANDARD 99` set; MSVC ignores it — accepted, C11 ⊇ C99 |
| implicit declarations | `-Werror=implicit-function-declaration` | `/we4013` | covered by `/W4 /WX` |
| 8.6 suspicious assignment | `-Werror=parentheses` | `/we4706` (assignment within conditional) | covered by `/W4 /WX`; remember: an extra () still suppresses it by design — constant-on-the-left stays the primary defense |
| 5.3.c sign mixing | `-Wsign-compare` | `/we4018` | covered by `/W4 /WX` |
| shadow | `-Wshadow` | `/we4456 /we4457 /we4459` (local/parameter/global hiding) | 4456/4457 are level-4 on; add explicit `/we` to be sure |
| 8.3.b default required | `-Wswitch-default` | `/we4062 /we4063` (off by default; enum-typed switches only) | MISSING — add `/we4062` (and the clang lane's `-Wswitch-default`) or record a matrix deviation |
| undef | `-Wundef` | `/we4668` | suppressed in-lane (`/wd4668`) — third-party-header noise; keep suppressed only with a matrix row |
| 5.4.b.iv float equality | `-Wfloat-equal` | no MSVC equivalent | run the clang-cl lane for this one (see below) |
| fall-through | `-Wimplicit-fallthrough` | no MSVC diagnostic for C | run the clang-cl lane; `// fall through` convention + review |
| VLAs | `-Wvla` | VLAs are a hard compile error in MSVC's C mode | structurally enforced |

Gaps worth a phase-5 note: the `Clang|GNU` hardened branch lacks
`-Wswitch-default` and `-Wfloat-equal` too — the one-command place to fix
both lanes is `CMakeLists.txt`; this file is the reference, the build script
is the truth.
