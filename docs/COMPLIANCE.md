# Compliance profile and status matrix

The normative regime for `tormin` is a hybrid subset, chosen per boundary
("all network and disk input is hostile"), not a full standard adoption:
CERT C as the security spine, **BARR-C:2018** as the style/correctness spine
(free enforcement kit vendored at `.agents/skills/c-security-audit/standards/
barr-c-2018/`, provenance in its PROVENANCE.md), and a Power of 10 subset for
verifiability. Official MISRA is paywalled and deliberately NOT audited
against. Machine-readable form: `.agents/skills/c-security-audit/profiles/
c-security.json` (with `coverage_map` into the BARR kit's 167-rule table).
Re-run the deterministic gates with `scripts/ci.ps1`; the strict compiler lane
lives in `scripts/build_audit.cmd`.

## 1. Profile

| Layer | Adopted | Mechanism that enforces it |
|---|---|---|
| CERT C (security spine) | MEM*, STR*, INT* (esp. INT32-C/INT36-C), ERR33-C, FIO47-C, MSC* at the network boundary | fail-closed `tm_parse_num` for the critical length/port/status fields (ADR-015), audit.sh `ints-parse` check (atoi/atol/atof/strtod and the strcpy-class APIs, blocking) |
| BARR-C:2018 (style/correctness spine) | adopted in full; kit configs at the repository root (`.clang-format` Allman/80/LF, `.clang-tidy`, `.editorconfig`); lexical gates (3.5/3.6/4.1/5.2/1.7/8.5 families) deterministic in `.agents/skills/c-security-audit/scripts/audit.sh`, with comment/literal stripping and a raw-byte CR detector | clang-format drift gate in `scripts/ci.ps1`; audit.sh `barr-c`/`ub-flow` checks; root `.clang-tidy` naming rules when clang-tidy is run; the public-header `readability-identifier-length` gate in `scripts/ci.ps1` |
| MISRA C | NOT adopted (paywalled); the historical MISRA subset items live on as BARR-C/HARDEN/CONTROLLED-ALLOC ids in the profile | — |
| Power of 10 subset | bounded loops, no recursion, static/dynamic asserts at parse boundaries, coverage of parsers | CODING_STYLE + CI greps; optional fuzz/sanitizer CMake lanes are present, with CI execution tracked in section 5 |

Documented deviations (stricter or looser than the letter of the standard):

| Area | Deviation | Justification |
|---|---|---|
| Control flow | no `goto` anywhere (stricter than MISRA 15.x's conditional ban and than BARR-C 1.7.c's advisory) | CODING_STYLE rule 8; the `scripts/ci.ps1` grep fails the build on a hit |
| Function pointers | allowed only through the section-2 backend vtables | ADR-013; a blanket ban would block the seam design |
| Dynamic allocation | allowed in the `common/util.c` wrappers and CLI backends, ceilinged by protocol sizes | ADR-014; consensus/microdescriptor documents are variable-size |
| VLAs | forbidden (`-Wvla` in the audit lane) | stack determinism with 64 KB directory bodies in play |
| BARRC-5.2.b (short/long) | Protocol parsers use fixed-width bounded conversions; OpenSSL API `long` parameters remain where required by the API | POSIX support makes the old Windows-only LLP64 justification stale; API-required types are documented deviations |
| BARRC-8.5.b (abort) | two intentional fail-fast `abort()` calls (`sources/tormin/protocol/tor-spec/crypto.c`, `sources/tormin-cli/backends/crypto/openssl.c`) | "abort over silent corruption" is the documented design; severity low, matrix-listed |
| Naming | existing `tm_`-prefixed globals and unsuffixed typedefs do not yet follow `g_`/`gp_`/`_t` | phase-5 rename pass is still open; new code follows CODING_STYLE rule 10 |
| Formatting | none open: Allman/80-column/LF is adopted and enforced | the mechanical format pass covers `sources/`, `include/`, `tests/`, `tools/`; the `scripts/ci.ps1` clang-format gate blocks drift |

## 2. Open findings and known gaps

| # | Finding (file / symbol) | Rule | Status / next step |
|---|---|---|---|
| G1 | `tm_buf_put` return values are ignored in the WHERE-HSDESC/KEYBLIND scratch accumulators (`sources/tormin/protocol/rend-spec/rend.c`): an allocation failure would hash a short buffer and silently yield wrong ring indices | CERT MEM38-C-adjacent / ADR-014 fail-closed intent | OPEN: check `tm_buf_put` in the credential, blinding and index helpers and break to `TM_HS_ERR`; re-run the KATs afterwards |
| G2 | Modulo bias in the selection draws of `pick_weighted` (`sources/tormin/protocol/path-spec/pathsel.c`) and `pick_rp` (`sources/tormin/protocol/rend-spec/rend_client.c`) | unbiased weighted/random selection | OPEN: use a uniform bounded draw or rejection sampling |
| G3 | `pick_weighted`'s `n_sub_ok` cross-role `/16` hook is an empty block | path-spec `/16` rule | OPEN: implement the filter or remove the hook |
| G4 | `tormin_build_circuit` computes and discards a local deadline (`(void) deadline` in `sources/tormin/tormin.c`); the timeout is passed on to `tm_client_build` | Power of 10 / API contract | OPEN: enforce the deadline or remove the dead value |
| G5 | Numeric parsing outside `tm_parse_num`: `strtol`/`strtoull(..., NULL, 10)` and `sscanf` remain in legacy field parsers (port lists, consensus `HSDir=` and `Bandwidth=`, onion descriptor numeric fields, HTTP status lines) | CERT INT32-C / INT36-C | CLOSED for protocol parsers: bounded full-token/prefix parsers and regression cases are in place. The CLI `cli_num` retains checked `strtol` with errno, full-consumption, and range validation |
| G6 | Two unchecked `tm_malloc` results in `sources/tormin/protocol/dir-spec/microdesc.c`: `md_from_cache` (lines 177-178: `char * dup = tm_malloc(doc.len + 2); memcpy(dup, ...)`) and the batch split loop (lines 347-348: `char * dup = tm_malloc(doc_len + 2); memcpy(dup, ...)`) | CERT-MEM35-C / CWE-476 (high) | CLOSED: allocation results are checked and failures propagate before copies or writes; Windows and POSIX suites pass |
| G7 | `parse_netdoc_datetime` called `strlen` on borrowed netdoc line pointers, allowing out-of-bounds reads for bare datetime keywords at EOF | HARDEN-NO-UB / CWE-125 (high) | CLOSED: all three datetime call sites use bounded slices derived from `tm_find_line` lengths; unit boundary cases and the exact 162-byte crash corpus seed provide regression coverage |

## 3. Accepted complexity

Channel and circuit state machines mirror the negotiating-channels
state-for-state; descriptor line parsers keep source-order arms so each
carries its spec citation (a dispatch table would break traceability);
the onion attempt-instrumentation table is deliberate diagnostics for
lt_onion; ntor v2/v3 dual stack is vector-mandated; the mocknet's
"last-specifier-wins" EXTEND2 parser is intentional mesh behavior.
These stay >~100-line or table-less by decision, not by drift.

## 4. Gate registry

| Check | Lives in | Fails build? |
|---|---|---|
| goto / banned APIs / magic literals / ADR-013 core leak / clang-format drift / api_proof | `scripts/ci.ps1` | yes, except magic literals: report-only |
| raw malloc/realloc/calloc outside whitelist, atoi/strtod in core, self-assign realloc, BARR lexical gates (3.5/3.6/4.1/5.2/1.7/8.5); high/medium findings block, notes feed this matrix | `.agents/skills/c-security-audit/scripts/audit.sh` | yes (called from `scripts/ci.ps1`) |
| clang-tidy header naming | `scripts/ci.ps1` runs it on `include/tormin/tormin.h` when available; `include/tormin/.clang-tidy` limits the check to identifier length | best-effort; skipped with a message when unavailable |
| Compiler hardening | `CMake TORMIN_HARDEN=ON` enables strict MSVC or GCC/Clang diagnostics | yes, in `scripts/build_audit.cmd` and the Windows CI workflow |
| GitHub Actions, `ubuntu-24.04`: audit.sh pre-pass + clang-format drift gate (the kit's `check.sh` is reference-only; its fail-on-note policy contradicts this matrix) | `.github/workflows/barr-c-2018.yml` | yes |
| GitHub Actions, `windows-2022`: build, unit, mocknet integration, API proof, strict audit profile | `.github/workflows/build-test.yml` | yes |

## 5. Hardening status

- Fuzzing lane: `TORMIN_BUILD_FUZZ=ON` builds parser harnesses with
  Clang/libFuzzer; `TORMIN_FUZZ_SANITIZE=ON` (default) adds ASan/UBSan only to
  fuzz objects. `tests/fuzz/run_fuzz.py` provides ci, extended, and scheduled
  profiles with isolated artifacts. Local Clang/WSL smoke and injected-failure
  checks pass; hosted GitHub Actions execution remains for CI.
- Sanitizer lane: `TORMIN_SANITIZE=ON` enables ASan/UBSan on Clang/GNU. The
  `.github/workflows/clang-sanitize-fuzz.yml` workflow runs unit tests and the
  fuzz profiles; hosted runner execution remains for GitHub Actions.
- Consensus datetime regression: the exact 162-byte crash input is retained in
  `tests/fuzz/corpus/fuzz_consensus/`; unit boundary cases cover bare keywords,
  missing values, LF/CRLF, short timestamps, and all three datetime fields.
- Coverage gate on protocol/ parsers (Power of 10 #9/#10).
- Allocator interface in section 2 (phase 2 of ADR-014; needs a consumer).
- Guard-state persistence and replay of known paths (ADR-010 scope note).
