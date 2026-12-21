# Provenance — BARR-C:2018 Enforcement Kit (vendored)

- Upstream: https://github.com/netrinomike/barr-c (mirror of the Barr Group kit)
- Path: `2018/` @ commit `75bcc16002f8e13ce161743461b9383de9d33388` (branch `main`)
- Fetched: 2026-11-19 (shallow clone; files copied verbatim; local changes: upstream
  `CLAUDE_BARRC.md` renamed to `AGENTS_BARRC.md` — harness-neutral name, content
  unchanged; `COMPILER_FLAGS.md` gained a project-local "MSVC (cl.exe)" section (2026-11-21),
  the GCC/Clang text above it is untouched upstream content; on 2026-11-20 the
  enforcement files adopted at the repository root (`.clang-format`, `.clang-tidy`,
  `.editorconfig`, `ci/github-actions.yml`) were deleted from this directory after
  their promoted copies were verified identical — see the table below)
- The standard itself: "BARR-C:2018 — Embedded C Coding Standard",
  https://barrgroup.com/embedded-c-coding-standard (free book, 167 rules, 45 bug-killing).

License statement carried by the kit's README (verbatim):

> (c) 2026 Barr Group. These configuration files may be freely copied into
> any project that adopts the BARR-C coding standard.

## How this skill uses each file

| File | Role here |
|---|---|
| `coverage_2018.json` | Authoritative phase-2 input: seeds one compliance-matrix row per rule (gated 61 / advisory 2 / gap 4 / review 100) — `gap` and `review` are the JSON `coverage` values; automatable-not-gated / code-review-only are prose equivalents only |
| `COVERAGE_2018.md` | Human-readable same map |
| `.clang-tidy` | Promoted verbatim to the repository root 2026-11-20 (adopted as the project's hard lane: `WarningsAsErrors: '*'`) and removed from this dir. The audit lane still runs **`.clang-tidy.housestyle`** (this dir) explicitly — same checks, naming-override and advisory differences noted there |
| `.clang-format` | Promoted verbatim to the repository root 2026-11-20 and removed from this dir: kit style (Allman, 80 col, `*` middle) now wins over house style; sources still carry the old formatting until a reformat pass runs |
| `COMPILER_FLAGS.md` | GCC/Clang flags (upstream text) + project-local MSVC translation cross-referenced against the `TORMIN_HARDEN` lane in CMakeLists (gaps surfaced there: 8.3.b switch-default and 5.4.b.iv float-equal are not yet on either hardened branch) |
| `check.sh` | Reference for the lexical gates; the gates are reimplemented in `scripts/audit.sh` (the only audit script; comment/literal stripping via awk, plus a raw-byte CR detector because Windows CRT text mode hides CRLF from grep — check.sh shares that blind spot). The root CI workflow (`.github/workflows/barr-c-2018.yml`) invokes this script from its vendored path, excluding `third_party/` (vendored sources are not project code) |
| `AGENTS_BARRC.md`, `CODE_GENERATION_POLICY.md` | Code-generation policy inputs for phase 5 fix authors |
| `.editorconfig` | Promoted verbatim to the repository root 2026-11-20 (80-col editor hint, LF, final newline) and removed from this dir |
| `ci/github-actions.yml` | Adapted into `.github/workflows/barr-c-2018.yml` (check.sh path pointed at this vendored dir, `third_party/` excluded) and removed from this dir |
| `errata_2018.html`, `README.md` | Carried verbatim for completeness |

## Known deviations of this repository from the kit

- Superseded 2026-11-20: the formatting family (braces 1.3.b, `*` placement 3.1.e,
  column limit 1.2.a) is NO LONGER a deviation — the kit's `.clang-format`,
  `.clang-tidy` and `.editorconfig` were adopted at the repository root. Until a
  `clang-format -i` pass runs, sources drift against the new root config.
- Naming 2026-11-21, decided: maximum proximity to the standard — the root
  `.clang-tidy` keeps the kit's options **verbatim** (`g_`, `gp_`, `_t`,
  `WarningsAsErrors: '*'`); no naming override at root. New code must follow
  the kit naming now (CODING_STYLE rule 10); existing `tm_`-style globals and
  unsuffixed typedefs are pending findings, closed by the phase-5 rename pass
  (~18 `extern` sites + typedef suffixes). The audit lane's advisory
  `.clang-tidy.housestyle` variant stays only as the soft lane — it is NOT a
  root-config deviation channel.
- `exit()` in the CLI main remains legitimate at the process seam (8.5.b) —
  `// barr-c:allow` or CLI whitelist; library code must not grow
  `abort/exit/setjmp/longjmp`.
