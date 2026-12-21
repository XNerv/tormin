# Detection family: ub-flow (undefined behavior and flow control)

## Purpose
Catch the UB classes that turn parser bugs into exploitable crashes or wrong-but-quiet behavior:
implicit narrowing conversions, VLAs defeating stack bounds, unbounded/reentrant control flow over
attacker-driven data, and missing assertion coverage at parse boundaries.

## Patterns to look for
- Implicit narrowing/sign conversion: audit lane must compile with `/W4 /permissive-` (MSVC) or
  `-Wconversion -Wsign-conversion` (clang); the finding class is "lane absent", see
  toolchain-hardening. In-code smell: `(uint16_t)atoi(...)`, arithmetic mixing `size_t` and `int`
  loop counters.
- VLAs (stack bound becomes input bound): pattern `\w+\s+\w+\s*\[\s*[a-z_]\w*\s*\]\s*;` — treat as
  high-recall/low-precision grep, confirm by reading the declaration's size expression. Compiler
  gate is `-Wvla` / `/W4` VLA diagnostics.
- Loop trip counts driven by wire fields without a max (`while (remaining) { parse(...); }`,
  `for (i = 0; i < n_hops; i++)` where `n_hops` came from a cell): Power-of-10 bounded-loop rule;
  a named protocol constant (in the TOR_* registry) must appear in or above the loop condition.
- Recursion in protocol paths: `goto` folklore does not matter here — but recursion without a
  static depth bound is a stack-overflow oracle for a network peer. Manual recipe (no single-line
  grep exists — the profile's old `own-name-call` placeholder was removed): 1) list function
  definitions in the file (declaration line + body brace range); 2) for each function, grep its
  body range for a call to that same name; a hit is direct recursion. Indirect (mutual)
  recursion needs the call graph of the parsers, not a grep. `scripts/audit.sh` has no recursion
  gate (partial pre-pass).
- Missing assertions at parse boundaries: `_Static_assert` on struct/wire-size assumptions,
  `assert`/bail on length invariants before slicing. Absence in files that slice buffers IS the
  finding (`mode: absence-is-finding`).
- Signed overflow in length math (`len - off` patterns where off may exceed len — unsigned wrap
  yields a giant copy length into the next memcpy).

## Confirming evidence required
Name the exact UB or unbounded resource, show the attacker-controllable quantity feeding it, and
show no cap constant exists on the path. A `-Wconversion` warning already suppressed at the call
site still needs the suppression justified in the matrix.

## Common false positives
- `goto`-free codebases: do not report "goto banned by project rule" as a MISRA violation — the
  project's own CODING_STYLE wins; record it as a profile adaptation, not a finding.
- Bounded loops whose bound is a `#define`d protocol maximum two lines away — grep context misses
  it; read the file before confirming.
- VLAs with a compile-time-constant-initialized variable (constant folding) — confirm with the
  actual toolchain, not a text pattern.
