# Detection family: verification — ORDER, ACCOUNTING, EVIDENCE (owner)

Prove the pass documented the code without touching it, cheapest check first,
so a wrong row dies before it costs a build cycle. Counterpart of
c-readability-audit's verification.md: same shape, INVERTED proof - there the
token stream had to change and every change had to be a claimed rename; here
the token stream must not change at all.

## Check order (canonical)
1. `selftest.py` - the skill proves its own mechanics (Phase 1 gate; red = do
   not touch the repo). Under 5 seconds, 72 checks in 30 blocks, needs no
   repository.
2. Per-file proof inside `apply_doc.py` - before a byte lands, the planned
   text is checked for token identity AND non-comment character identity
   against the pristine file; a mismatch leaves the file byte-intact. This
   gate is inside the writer, so it cannot be forgotten.
3. `doc_check.py ROUND/decisions.csv ROOT --token-identity` - the same proof
   over the tree against git HEAD, as re-runnable evidence (the Phase-4
   output contract). Prints `TOKEN-IDENTITY: n documented file(s) proved, 0
   problems`.
4. `doc_check.py ROUND/decisions.csv ROOT` - structural: the coverage matrix
   re-derived from the tree (the worklist must be empty for everything not
   excluded), plus the dialect findings: tags inside a `/*` comment, a
   `@param` naming a parameter the signature does not have, `@return` on a
   void function, a `@brief` that repeats the entity name, over-width comment
   lines, tabs, trailing blanks, CR bytes, a ledger block written flush
   under the line above (the blank-line rule, doc-style.md).
5. Recount: `doc_inventory.py ROOT --out ROUND/inventory-again.csv`, then
   `report_skeleton.py ROUND --before ROUND/inventory.csv --current
   ROUND/inventory-again.csv` - the accounting line.
6. Doxygen, when the binary exists: `doc_check.py ... --doxygen` runs
   `docs/doxygen/Doxyfile` (WARN_IF_UNDOCUMENTED, WARN_NO_PARAMDOC and
   WARN_AS_ERROR are already YES there, so doxygen's own exit code is the
   gate) and normalises its warnings into ledger lines.
7. ONE cycle of build + unit + integ + formatter-CI (`scripts/ci.ps1`), at the
   END, never per row. Compiler before CI; everything mechanical before the
   compiler.

## Accounting (acceptance criterion)
`entities_none_before - entities_none_after == regions_written(apply.log)`,
plus or minus rows documented at their declaration elsewhere (`exempt` +
flag `decl-elsewhere`) and labelled-group rows (`grouped`). Any mismatch is a
row that did not fire or fired on the wrong entity - investigate before
closing; the Phase-2 printout (`none=... partial=... full=...`) is the §0
baseline, not a number to remember.

## Degraded evidence (report section 4, always a line)
- **Doxygen binary absent**: `doc_check --doxygen` prints `EVIDENCE DEGRADED`
  and returns green on the structural part ONLY. A gate that did not run is
  never reported as passed: name it in §4, and use `--require-doxygen` where
  a CI job must fail instead. As of 2026-12-17 the binary is not on PATH here
  and no CI workflow runs doxygen (.github/workflows/* has no doxygen step):
  the structural check plus the token proof is what this repo can actually
  prove today, and the report must say so in those words.
- **Doxyfile scope is narrower than the audit scope**: `FILE_PATTERNS = *.h
  *.md` (docs/doxygen/Doxyfile:7) and `INPUT = include sources docs` (line 5)
  - no `.c`, no `tests/`, no `tools/`. The inventory governs the audit
  surface; doxygen's warnings govern only what the Doxyfile admits. Decision
  D1 is the one line that can change that, and changing it is a product
  config change, not a skill step.
- **clang-format absent**: `apply_doc.py --format` reports it and leaves the
  files written but unformatted (never a silent skip). The engine's own
  wrapping keeps the files inside the budget either way.

## Red-gate protocol
A failing gate is reproduced on the untouched baseline (`git stash`, or a
fresh worktree) and re-run. Identical failure = pre-existing: record it with
evidence and move on - do not fix it inside this skill run. A failure that
only appears after apply is a wrong row: the row dies, the file is intact,
and the reason goes to `apply.log` + section 4.

## Evidence (report.txt §5)
Paste verbatim, with exit codes: the token-identity summary line, the
`doc_check` structural line and its findings, the recount totals, the doxygen
command and its rc (or the `EVIDENCE DEGRADED` line), the build + ctest
final lines, the formatter drift count. "It is green" in prose is not
evidence. Numbers come from `report_skeleton.py`, never from memory.

## Common false positives
- **"The comment says so"**: a doc comment that reads plausibly and is
  unanchored. Prose is not proof - traceability.md is the owner and the
  writer enforces it.
- **Prose counted as coverage**: an untagged `/* ... */` above a function is
  migration material (`prose=y`), not documentation; the state stays `none`.
- **clang-format reflow**: the root `.clang-format` inherits LLVM, where
  `ReflowComments` is on, and the file sets no override - so a format pass
  re-wraps comment prose and can split a spec citation off its visual line
  (docs/CODING_STYLE.md:22-23). The writer owns the wrap and does NOT run the
  formatter by default; with `--format` the token proof re-runs afterwards and
  must still say 0 drift.
- **The scope hole**: `build*` as an exclude entry matches the FILE
  `sources/tormin/protocol/tor-spec/build.c`, and the shared library's safety
  FLOOR matches it too - so a file can leave the audit surface while every
  script stays silent. `doc_inventory.scope_files` prints a `SCOPE WARNING`
  naming the file; a run that prints one must fix the profile (this skill's
  does: it excludes the directories `build` and `build-audit` by name).
- **Double documentation**: a definition in a `.c` and its prototype in a
  `.h` both carrying the contract. Two copies diverge; the matrix gives the
  definition `func_public: []` and the row is `exempt` with
  `decl-elsewhere`. If the declaring header is excluded (mocknet), the
  definition keeps its full requirement.
- **A doxygen run against a stale `docs/api/`**: output is gitignored; delete
  or ignore it, the gate is the warning list, not the HTML.
- **Do not feed the skill's own `.py` files to the C formatter** (the same
  scar the sister skill documents): clang-format mangles Python while keeping
  it parseable. Scope format commands to the code directories.

## Why not the obvious tools
- `dox`, `libclang`, clangd: symbol-exact, but they need a compilation
  database for the target and cannot tell that a `@brief` is a lie. The
  token-identity proof plus anchored text is what catches a wrong comment;
  a parse tree only catches a misplaced one.
- Doxygen's own warnings: necessary (undocumented declaration, missing
  parameter doc) but insufficient: with `RECURSIVE` and `*.h` only, a `.c`
  that never enters the build cannot be checked by it at all, and an
  anchored-but-wrong sentence is invisible to any parser.
