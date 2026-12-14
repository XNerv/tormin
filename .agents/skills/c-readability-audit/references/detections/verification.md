# Detection family: verification (mechanical trust, cheap-first)

## Purpose
Prove the pass changed NAMES only, never ENTITIES — with the cheapest reliable
check first, so a wrong rule dies before it costs a build cycle.

## Patterns to look for
Order and what each step can catch:
1. `scripts/token_check.py decisions.csv ROOT` — token-stream diff (comments
   blanked, string literals hash-sentinel, whitespace-insensitive): every token
   difference must appear as a mapped old→new pair in decisions.csv. Catches:
   renames that leaked into literals/comments, string-adjacent token damage,
   undeclared side effects. Runs in seconds; do it after EVERY apply.
2. Re-inventory + ACCOUNTING — `hits_before - hits_after == renames_applied`
   (follow-alongs of ≥2 chars excluded from the 1-char histogram, counted
   separately). A mismatch is either a rule that never fired or one that fired on
   the wrong entity; both are round failures per the acceptance criterion.
3. Residue grep of every old name (word-boundary + member forms `.name`,
   `->name`) → zero real occurrences outside excludes.
4. Clean build → full test suite → project CI script → formatter drift gate
   (official formatter `--dry-run -Werror`). One cycle, at the end — not per rule.
5. Baseline comparison for any red gate: reproduce on the untouched tree
   (`git stash` / fresh worktree) and re-run. Identical failure = pre-existing,
   record it with evidence and move on; do not "fix" it inside this skill's run.

## Confirming evidence required
report.txt §5 embeds, verbatim: the token-check summary line (files/problem
count), build + test final lines with exit codes, CI verdict line, formatter
drift count, and the residue-grep command output. Exit codes are pasted, not
paraphrased — a "CI green" claim without output counts as unverified.

## Common false positives
- Token-check "diffs in comments": comments are blanked BEFORE tokenization — if a
  comment difference appears, a rule really did touch a comment: treat as red.
- "Tests pass ⇒ semantics preserved": entity mislabels compile and pass. Only
  the decisions-mapped token proof plus the human pass over guards, free paths
  and loop indices (read those diff hunks line by line) covers it.
- Formatter noise in the diff: run the token check BEFORE and AFTER the formatter;
  before proves the rename, after proves the format pass changed whitespace only.
- Silent JSON key overrides: a profile patched by hand can carry the same key
  twice (e.g. two `"K3"` rows) and `json.load` keeps only the last, so the
  stale text is invisible. Lint every profile at Phase 1 with
  `json.load(f, object_pairs_hook=...)` that raises on duplicate keys.
- Accounting off-by-small: case-insensitive grep double-counts (`len` hits
  `Lens`); use word-boundary, case-sensitive patterns, or your ledger will chase
  ghosts.
