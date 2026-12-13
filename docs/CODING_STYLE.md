# Coding style

One standard, mechanically enforced: **BARR-C:2018** (kit adopted at the
repository root — `.clang-format` Allman braces / 80-column / LF,
`.editorconfig`, `.clang-tidy` with `WarningsAsErrors: '*'`), with
clang-format 16+ owning formatting from the root `.clang-format` file.
Existing sources carry the adopted format: the mechanical reformat pass
landed 2026-12-06 (token-identical, CI-gated); the rename pass
(`g_`/`gp_`/`_t`) remains scheduled audit work (skill phase 5, tracked in
docs/COMPLIANCE.md). **New code follows this file as of now** — no new
file joins the tree in the old style. To format a file
(or the tree):

    clang-format -i (Get-ChildItem sources,include,tests,tools -Recurse -Include *.c,*.h)

Human rules clang-format cannot enforce:

1. One statement per line. No "tm_buf b; tm_buf_init(&b);" squeezes.
2. Braces always, even for one-liner bodies; else/case never inline.
3. Blank line between logical blocks; exactly one is allowed, never two.
4. Comments sit above the code they explain; trailing comments only for
   one-word clarifications. Spec citations keep the page on the same
   visual line (clang-format reflows prose, not links).
5. Functions: locals first (one per line, initialized), then the body;
   early-return on error before any allocation side effects; every
   allocation's failure path frees what the function already owns.
6. Pointer declarations keep the `*` surrounded by spaces (BARR-C 3.1.e,
   `uint8_t * p` — kit PointerAlignment: Middle); parameters that receive
   buffers keep const where possible.
7. Order within a file: file banner with spec citations, includes,
   constants, types, forward declarations, static helpers, public
   functions (roughly call-graph order, top-down).
8. No goto, no labels, anywhere in the tree. Structure error paths
   instead: allocation-free check helpers with early returns, or one
   cleanup block run exactly once by a wrapper. The do{...}while(0) +
   break idiom is the standard for multi-step blocks (where break would
   exit the wrong scope - inside a loop or switch - use a local bail
   flag instead). The CI greps for goto and fails the build on a hit
   (stricter than BARR-C 1.7.c's advisory preference; deliberate).
9. No tabs, no trailing whitespace, no lines over 80 columns (BARR-C
   1.2.a; was 96 pre-adoption). No CR bytes: LF endings only (3.6.a).
   String literals that must stay long carry a trailing //ok comment
   only where splitting would change bytes.
10. Naming (BARR-C 4.1/5.1/6.1/7.1, enforced by the root .clang-tidy):
    functions/variables/parameters lower_case; macros and enum constants
    UPPER_CASE; new typedefs end `_t`; global variables start `g_` and
    global pointers `gp_` (7.1.j/k). Module attribution (`tm_`) stays in
    the rest of the name and in file/symbol prefixes for non-globals.
    Existing `tm_`-style globals and unsuffixed typedefs are pending the
    rename pass; new code must not add violations.
    `tm_` is the tormin module tag - Tor + minimal - kept on all
    non-public internal symbols; the public API uses `tormin_` (rule
    11). The `g_`/`gp_`/`_t` renaming of globals and typedefs remains
    the open phase-5 item (tracked in docs/COMPLIANCE.md).
    Single-letter parameters are reserved for loop counters and for n as
    byte/element count (the spec's own usage); every other parameter name
    must say what it carries (terms and roles: docs/GLOSSARY.md). The
    public header is gated mechanically: scripts/ci.ps1 runs clang-tidy
    readability-identifier-length over include/tormin/tormin.h
    (scripts/header-naming.clang-tidy; IgnoredNames n/i/j/k).
11. Public surface is include/tormin/tormin.h alone: opaque types, C99
    stdint/stddef only, no OpenSSL, no sockets, no wire structs. New
    functionality lands behind that header; everything else stays in
    headers beside the module implementation under sources/tormin/protocol/.
    scripts/api_proof.ps1 enforces it.
