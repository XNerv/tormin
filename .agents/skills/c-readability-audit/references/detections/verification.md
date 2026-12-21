# Detection family: verification — ORDER, ACCOUNTING, EVIDENCE (owner)

Prove the pass changed NAMES only, never ENTITIES — with the cheapest
reliable check first, so a wrong rule dies before it costs a build cycle.

## Check order (canonical)
0. `diff_ledgers.py A.csv B.csv --out ROUND/doubleblind.md` — BEFORE
   merging/applying, when two independent worker ledgers exist:
   agree/clash/only-A/only-B adjudication worksheet. It decides
   nothing itself; clashes are adjudicated by naming source, then
   `merge_ledgers.py` runs. (Not a post-apply gate.)
1. `selftest.py` — the skill proves its own mechanics (Phase 1 gate;
   red = do not touch the repo).
2. `token_check.py DECISIONS.csv ROOT` — token-stream diff vs baseline
   (comments blanked, literals hash-sentinel, reflow-proof): every token
   difference must be a mapped rename/follow pair in the decisions
   (chains like `j->off->offset` close transitively over CSVs). Run after
   EVERY apply; fastest trust builder.
3. `token_check.py DECISIONS.csv ROOT --positional` — every token pair
   from the diff must be CLAIMED at that line by the rule owning its
   domain (pair mode alone is blind to a same-spelling wrong-position
   edit; see SKILL.md Phase 5). Run after EVERY apply, same as step 2.
4. `token_check.py DECISIONS.csv ROOT --residue` — no old name survives
   in code regions anywhere in scope (word boundary + member forms).
5. Re-inventory + ACCOUNTING + `report_skeleton.py` (§0/§2-3 generated
   from artifacts — numbers come from files, never from memory).
6. Clean build. 7. Full test suite. 8. Project CI + formatter drift gate.
   One cycle of 5-8 at the END, never per rule; mechanical checks before
   the compiler, compiler before CI.

## Accounting (acceptance criterion)
`inventory_hits_before - inventory_hits_after == renames_applied`, plus or
minus documented follow-alongs (2+ char companions are excluded from the
1-char histogram and counted separately). Any mismatch is a rule that did
not fire or fired on the wrong entity: investigate before closing. The
1-char count the inventory script prints is the §0 baseline; mask() blanks
include-path tokens, so they never inflate it (v2 corpus correction,
2026-12-13 - note it once in the first post-v2 report).

## Red-gate protocol
A failing gate is reproduced on the untouched baseline (git stash / fresh
worktree) and re-run. Identical failure = pre-existing: record it with
evidence and move on — do not fix it inside this skill run.

## Evidence (report.txt §5)
Embed verbatim: token-check summary line, build + test final lines WITH
exit codes, CI verdict, formatter drift count, residue-grep output.
A "green" claim without output counts as unverified. Renaming then
building is not done: compilers never flag an entity mislabel; only the
decisions-mapped token proof plus a human pass over guards, free paths
and loop indices (those diff hunks read line by line) covers it.

## Common false positives
- Token diffs "in comments": comments are blanked BEFORE tokenization —
  if a comment difference appears, a rule really touched it: red.
- Tests pass implies semantics preserved: mislabels compile and pass.
- Formatter noise: run the token check BEFORE and AFTER the formatter —
  before proves the rename, after proves the format pass touched
  whitespace only.
- Silent JSON drift: a hand-patched profile can carry a duplicate key
  (json.load keeps the last, silently) or LOSE a key a script needs.
  Both abort at load ONLY in the profile-loading scripts
  (`inventory.py`, `apply_renames.py`, `token_check.py`, via
  `audit_common.config`: duplicate + required keys).
  `merge_ledgers.py`, `diff_ledgers.py` and `report_skeleton.py` take
  no `--profile` and never read one, so they enforce neither.
- A `git diff --name-only | clang-format -i` loop without a path filter
  feeds the skill's own .py tools to the C formatter, which mangles them
  while keeping them parseable. Scope format commands to the repo code
  dirs. (True story — the same review found member rules renaming
  accesses only, never struct declarations; the engine now does both,
  selftest t10 guards it.)
- Case-insensitive residue grep double-counts (`len` hits `Lens`): use
  the mask/word-boundary tooling, not raw grep.
- Clean-up rounds skipping the spec: rounds 2+ are exactly where prior
  rounds guesses surface — Phase 1 joins the old decisions.csv and the
  re-audit is mechanical, by inventory join, not by memory.

## Why not the obvious tools
- clangd/LSP rename is symbol-exact but needs a compile_commands database
  in the target repo; this engine stays text-first so it works anywhere
  (with a CDB, a clangd cross-check of func/member renames is a bonus,
  never a gate).
- clang-tidy readability-identifier-naming enforces fixed prefix/case,
  not role semantics — cannot replace the K-table; not gated on.
