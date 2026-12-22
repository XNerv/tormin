# Detection family: verification — ORDER, ACCOUNTING, EVIDENCE (owner)

Prove the pass documented the code without touching it, cheapest check
first, so a wrong row dies before it costs a build cycle. Counterpart of
the sister skill's verification family: same shape, INVERTED proof -
there the token stream had to change and every change had to be a
claimed rename; here the token stream must not change at all. This file
is project-neutral: no file, line, decision id, config path or tool
version is cited; every rule argues for itself, and the concrete values
- the Doxyfile, the CI configuration, the formatter - are the project's.
It speaks only of roles; the skill's owners table maps role to script.

## Check order (canonical)
1. The selftest - the skill proves its own mechanics (Phase 1 gate; red
   = do not touch the repo). Runs in seconds and needs no repository
   tree, but it is NOT self-contained: it imports the sibling
   `c-readability-audit` skill's shared library, so both skills must
   sit side by side (see SKILL.md, Dependencies). The exemplar probes
   (t47c/t47d) run only when the repo is present and go dormant
   without it. Its own printout is the current check count - this file
   does not restate it. The numbers live in the round directory, not
   in this doc.
2. Per-file proof inside the engine - before a byte lands, the planned
   text is checked for token identity AND non-comment character identity
   against the pristine file; a mismatch leaves the file byte-intact.
   This gate is inside the writer, so it cannot be forgotten. The
   `--spacing` pass is the same gate with a narrower promise: it
   inserts one blank line above a welded block and re-proves both
   streams per file; a spacing insert that moves a token is an
   error, never a write.
3. The checker, token-identity mode (`ROUND/decisions.csv ROOT
   --token-identity`) - the same proof over the tree against git HEAD,
   as re-runnable evidence (the Phase-4 output contract). Prints
   `TOKEN-IDENTITY: <n> documented file(s) proved, <m> problems`
   (base <ref>) - a template, not a fixed string: the counts are the
   run's, and a green run has <m> = 0.
4. The checker, structural mode (`ROUND/decisions.csv ROOT`) - the
   coverage matrix re-derived from the tree (on a full gate run - no
   `--only` - the worklist must be empty for everything not excluded
   and structural gaps are charged to the gate; a `--only` run is a
   pilot and reports its gaps uncharged; a ledger path given but
   unreadable is an error, never a green 'structural pass only'),
   plus the dialect findings: tags inside
   a `/*` comment, a `@param` naming a parameter the signature does not
   have, `@return` on a void function, a `@brief` that repeats the entity
   name, over-width comment lines, tabs, trailing blanks, CR bytes, a
   ledger block written flush under the line above (the blank-line rule,
   doc-style.md). The dialect rules doc-style.md marks check (stacked
   blocks over declarators, the language boundary, documented twice, the
   closed @par vocabulary, Cite:, fatal-in-@note) belong to this same
   pass - doc-style.md owns their wording; this list is not a second
   copy.
5. Recount: the inventory re-runs over the tree
   (`ROOT --out ROUND/inventory-again.csv`), then the reporter diffs the
   two inventories (`ROUND --before ROUND/inventory.csv --current
   ROUND/inventory-again.csv`) - the accounting line.
6. Doxygen, when the binary exists: the checker (`... --doxygen`) runs
   the project's Doxyfile (WARN_IF_UNDOCUMENTED, WARN_NO_PARAMDOC and
   WARN_AS_ERROR are on there, so doxygen's own exit code is the gate)
   and normalises its warnings into ledger lines.
7. ONE cycle of build + unit + integ + formatter check, through the
   project's CI configuration or its build scripts, at the END, never
   per row. Compiler before CI; everything mechanical before the
   compiler.

## Accounting (acceptance criterion)
The reporter owns the formula (SKILL.md terminology, `report_skeleton.py`):
`moved = (none_before - none_after) + (partial_before - partial_after)`
and the run is `MATCH` iff `moved + state-neutral rows ==
regions_written(apply.log)`, where a state-neutral row is a ledger row
whose entity was already `full`/`exempt`/`excluded` before the round
(e.g. a CONTRADICTORY rewrite on an entity the matrix already called
`full`). So a `partial` -> `full` move counts exactly like a
`none` -> `full` move, and a state-neutral write is not forgiven as
`<=`. Any `MISMATCH` is a row that did not fire or fired on the wrong
entity - investigate before closing; the Phase-2 printout
(`none=... partial=... full=...`) is the §0 baseline, not a number to
remember.

## Degraded evidence (report section 4, always a line)
- **Doxygen binary absent**: the checker `--doxygen` prints
  `EVIDENCE DEGRADED` and returns green on the structural part ONLY. A
  gate that did not run is never reported as passed: name it in §4, and
  use `--require-doxygen` where a CI job must fail instead. Probe at
  round start (`doxygen --version`; search the project's CI
  configuration for a doxygen step) and record the finding, dated.
  While both are absent, the structural check plus the token proof is
  all the run can actually prove, and the report must say so in those
  words.
- **Doxyfile scope is narrower than the audit scope**: the project's
  Doxyfile may admit less than the audit covers - a file pattern that
  omits `.c`, an input list that omits the test or tool directories.
  The inventory governs the audit surface; doxygen's warnings govern
  only what the Doxyfile admits. Only a product decision record - the
  project's ADR - can change that, and changing it is a product config
  change, not a skill step.
- **Formatter absent**: the engine's `--format` reports it and leaves
  the files written but unformatted (never a silent skip). The engine's
  own wrapping keeps the files inside the budget either way.

## Red-gate protocol
A failing gate is reproduced on the untouched baseline (`git stash`, or a
fresh worktree) and re-run. Identical failure = pre-existing: record it
with evidence and move on - do not fix it inside this skill run. A
failure that only appears after apply is a wrong row: the row dies, the
file is intact, and the reason goes to the engine log (`apply.log`) +
section 4.

## Evidence (report.txt §5)
Paste verbatim, with exit codes: the token-identity summary line, the
checker structural line and its findings, the recount totals, the
doxygen command and its rc (or the `EVIDENCE DEGRADED` line), the build
and test-runner final lines, the formatter drift count. A prose claim
that everything is green is not evidence. Numbers come from the
reporter, never from memory; they live in the round directory, not in
this doc.

## Common false positives
- **The comment says so**: a doc comment that reads plausibly and is
  unanchored. Prose is not proof - traceability.md is the owner and the
  writer enforces it.
- **Prose counted as coverage**: an untagged `/* ... */` above a
  function is migration material (`prose=y`), not documentation; the
  state stays `none`.
- **Formatter reflow**: a formatter that reflows comments - the common
  default - re-wraps comment prose and can split a spec citation off its
  visual line, stranding the claim from its page, so the reader can no
  longer see which passage decided the claim. The writer owns the wrap
  and does NOT run the formatter by default; with `--format` the token
  proof re-runs afterwards and must still say 0 drift.
- **The scope hole**: a broad exclude entry can match a real source
  FILE - `build*` matches a `build.c` sitting in an ordinary source
  directory, and a profile's safety floor can match it too - so a file
  can leave the audit surface while every script stays silent. The
  inventory's scope pass prints a `SCOPE WARNING` naming the file; a
  run that prints one must fix the profile - exclude the build
  directories by directory name, never by a prefix pattern that can
  reach source files.
- **Double documentation**: a definition in a `.c` and its prototype in
  a `.h` both carrying the contract. Two copies diverge; the matrix
  gives the definition `func_public: []` and the row is `exempt` with
  `decl-elsewhere`. If the declaring header is excluded from the audit
  surface (a mock or generated header), the definition keeps its full
  requirement.
- **A doxygen run against a stale generated-output directory**: the
  rendered output is gitignored; delete or ignore it, the gate is the
  warning list, not the HTML.
- **The skill's own scripting files must not meet the C formatter**
  (the same scar the sister skill documents): the formatter mangles
  high-level script files while keeping them parseable, so the damage
  is invisible to a syntax check. Scope format commands to the code
  directories.
- **A stale exemplar citation in these docs**: the families quote
  `exemplar-file:N` as evidence, and the project's exemplar moves with
  every content round. The selftest checks every such citation for
  bounds and content; when it fires, re-probe the real lines and fix
  the doc before that citation is quoted again.

## Why not the obvious tools
- `dox`, `libclang`, clangd: symbol-exact, but they need a compilation
  database for the target and cannot tell that a `@brief` is a lie. The
  token-identity proof plus anchored text is what catches a wrong
  comment; a parse tree only catches a misplaced one.
- Doxygen's own warnings: necessary (undocumented declaration, missing
  parameter doc) but insufficient: with `RECURSIVE` and header patterns
  only, a `.c` that never enters the build cannot be checked by it at
  all, and an anchored-but-wrong sentence is invisible to any parser.
