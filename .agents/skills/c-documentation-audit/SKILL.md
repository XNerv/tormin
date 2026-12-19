---
name: c-documentation-audit
description: Document C code in the repository's Doxygen dialect - standard,
  readable, organised - across every declaration surface (public API, internal
  headers, implementation, tests, tools); derive the contract from the code
  with a file:line or spec anchor per assertion, migrate the prose comments the
  house already writes to tags, emit report + machine decisions CSV, prove the
  code never moved, verify mechanically.
whenToUse: When C code must be documented, re-documented after a rename or
  behaviour pass, or brought under a documentation gate - including audits that
  must show which claims are proven and which are not - without editing a
  single token of code.
---

# C documentation audit (Doxygen, house dialect)

You are the senior C developer of this repo: a reader who opens a header must
learn the contract there, and a reader who opens a `.c` must learn what the
file implements and what its state means. This is a FIXING audit (the engine
writes comments), so every judgment is mechanically verified and reversible
only by git. Counterpart of `c-security-audit` (SAFE) and
`c-readability-audit` (READS): this one decides DOCUMENTED or not. Same
five-phase shape, same evidence bar, different object - there the engine
moved identifiers and proved the comments did not; here the engine moves
comments and proves the identifiers did not.

Doctrine (never negotiable):

1. **The skill writes comments only.** The code's token stream is immutable,
   and Phase 4 proves it twice (token stream and non-comment characters) per
   file, then again against git. Reversal is `git checkout`, never an
   "un-document" mode.
2. **Truth over decoration.** Behaviour is read from the code with an anchor,
   never inferred from a function's name; a sentence without an anchor does
   not enter the file (traceability.md). A `@brief` that repeats the
   identifier is a finding, not a documentation.
3. **`include/tormin/tormin.h` is normative for the DIALECT and is an
   ordinary audit target.** Its conventions define the matrix (where a
   *convention* disagrees with the matrix, the matrix is wrong and gets
   corrected); its individual lines are not above the gate - a stale
   `@param`, a missing `@return` or a brief that repeats the name there is
   the same GAP/CONTRADICTORY row as anywhere else, written by the same
   engine. Because it is the public surface, edits there go through
   double-blind (two independent authors + the worksheet) and every changed
   line is listed in report section 4.
4. **Spec citations are documentation.** `docs/torspec/**` is the normative
   vendored spec (docs/decisions/ADR-016); touching a citation is vandalism -
   the same doctrine as the sister skill.

## Where each rule lives (owners; do not restate them elsewhere)

| Concern | Owner |
| :--- | :--- |
| Machine parameters (scope, tempdir, width, classes, matrix, anchor/doxygen/formatter) | `profiles/c-documentation.json` (scripts enforce presence at load; partial profile = abort) |
| The Doxygen dialect: what a comment must contain and how it reads | `references/detections/doc-style.md` |
| Depth per surface, exclusions, the four matrix-narrowing rules | `references/detections/coverage-model.md` |
| Anchor grammar, rejection policy, ambiguity handling | `references/detections/traceability.md` |
| Check order, accounting, evidence bar, degraded gates, red-gate protocol | `references/detections/verification.md` |
| Declaration parsing, doc-state verdict, the shared scope gate | `scripts/doc_inventory.py` docstrings |
| decisions.csv column semantics + the writer's guarantees | `scripts/apply_doc.py` docstring |
| Anchor adjudication, structural/style findings, token-identity proof, doxygen gate, double-blind worksheet, worker merge | `scripts/doc_check.py` docstrings |
| Report numbers | `scripts/report_skeleton.py` |
| Shared lexer/token/CSV machinery | `../c-readability-audit/scripts/audit_common.py` - imported, never copied (selftest t1) |

This file owns only the PROCEDURE and the OUTPUT CONTRACT. A rule found in
two places is a bug: point to the owner instead.

## Terminology (house vocabulary; the owners above define the rules)

- **DOCUMENTED / GAP / CONTRADICTORY / EXCLUDED** - the four verdicts
  (`verdict` column). CONTRADICTORY means the comment and the code disagree:
  fix the text, never the code (decision D4).
- **anchor** - a `file:line`, `file:line-line`, `path#heading` or `ADR-NNN`
  reference that proves an assertion; unresolvable means rejected.
- **gate** - a check that must pass before the next step runs (selftest, the
  in-writer proofs, token identity: not reports).
- **evidence** - verbatim command output with exit codes in §5; any other
  claim about a green pipeline is prose, not proof.
- **degraded** - a gate that could not run (no doxygen binary, no formatter):
  it is named in §4, never counted as passed.
- **accounting** - `none_before - none_after == regions_written`, plus or
  minus the documented exemptions (verification.md).
- **tN** - selftest block ids (t1..t28): numbered contracts, not a test
  framework.

## Quick start

Run from the repository root; `scripts/` is
`.agents/skills/c-documentation-audit/scripts/`.

    python scripts/selftest.py                            # gate, <5 s, no repo
    python scripts/doc_inventory.py . --new-round         # ROUND + recon/
    # classify ROUND/inventory.csv -> ROUND/decisions_<group>.csv   (Phase 3)
    python scripts/doc_check.py --merge ROUND             # workers -> decisions.csv
    python scripts/doc_check.py A.csv . --against B.csv   # double-blind
    python scripts/apply_doc.py ROUND/decisions.csv . --recount   # ledger truth
    python scripts/apply_doc.py ROUND/decisions.csv . --dry
    python scripts/apply_doc.py ROUND/decisions.csv . > ROUND/apply.log 2>&1
    # format the files the apply wrote (the CI format gate owns the tree):
    clang-format -i --style=file <the paths apply.log names>
    python scripts/doc_check.py ROUND/decisions.csv . --token-identity
    python scripts/doc_check.py ROUND/decisions.csv . --out ROUND/worklist.csv
    python scripts/doc_check.py ROUND/decisions.csv . --doxygen
    python scripts/doc_inventory.py . --out ROUND/inventory-again.csv
    python scripts/report_skeleton.py ROUND --before ROUND/inventory.csv \
           --current ROUND/inventory-again.csv > ROUND/report.txt

The real apply's stdout+stderr IS `apply.log` (input of §3 and of the
accounting line). `--recount` and `--merge` rewrite the LEDGER, never code,
and run before the apply. The round directory is `build/c-documentation/
roundN/` - pass it as `ROUND`.

Artifacts live ONLY under `build/c-documentation/roundN/` (profile workspace
tempdir; git-ignored): `recon/` caches, `inventory.csv`, `decisions*.csv`,
`apply.log`, `worklist.csv`, `report.txt`. Never scatter temp files into the
source tree; nothing of this skill is ever committed.

## Phase 1 - Recon (read-only, cached once)

`selftest.py` FIRST: it proves the skill's own mechanics in under 5 seconds
(mask and shared-lib integrity, parser shapes, matrix narrowing, composition,
the comment-only proofs, transactionality, atomic preflight, anchor
resolution, degradation, house style); red means stop before touching the
repo. Then `doc_inventory.py . --new-round` bootstraps `roundN/` with
`recon/dialect.txt` (the exemplar's tag census), `recon/banners.txt` (every
file's leading comment, raw), `recon/cites.txt` (every citation the tree
already carries - the anchor pool) and `recon/state.txt` (modules with
file-scope state, so the invariant rule has a worklist), plus the inventory
and `decisions-previous.csv` from the last round. A previous round IS input:
re-audit its rows mechanically by joining inventories, not by memory. Record
`git rev-parse --short HEAD` and `git status` in §0. Read the printed summary,
not the CSV dumps. Fix the four open decisions now and record each in §4:
**D1** Doxyfile `FILE_PATTERNS`/`INPUT` (a product config change - one line in
the report, approved by the maintainer, plus `EXTRACT_STATIC` if `.c` joins);
**D2** doxygen in CI (out of scope here - open an item in docs/COMPLIANCE.md);
**D3** depth in tests/ and tools/ (the matrix's floor: banner + one line per
case); **D4** CONTRADICTORY means fix the text, and where the doubt is about
behaviour, file it and write nothing.

## Phase 2 - Inventory (one script pass, zero manual counting)

`--new-round` already wrote `inventory.csv`: one row per
`(file, entity, kind)` - class, lines, `state` (none/partial/full/exempt/
excluded), `prose` (migration material), `missing` (the exact tags, with the
offending parameter names), `params`, `flags`. Analysis reads ONLY the CSV
aggregates; raw source never enters the reasoning context except at the cited
lines. Re-run `doc_inventory.py . --out ROUND/inventory.csv` only if the tree
changed since. The printed `none=...` total is the §0 baseline (first round on
this repo: 1268 of 1998 entities, 56 full - the exemplar - 480 exempt,
194 excluded). If the run prints a `SCOPE WARNING`, the profile excludes a
real source file by name: fix the profile before counting anything (see
verification.md).

## Phase 3 - Classify/Author (parallel fan-out over disjoint files)

If a delegation tool exists, fan out one worker per disjoint file group
(`.h` and its `.c` together, or the group cannot agree on who owns the
contract); otherwise run the same loop sequentially. Each worker gets: its
inventory rows, its `recon/cites.txt` slice, and the three judgment refs
(doc-style, coverage-model, traceability). It returns `decisions_<group>.csv`
rows: verdict + the comment text (one tag per line, `\n`-escaped - the engine
owns layout) + one anchor per assertion. Rules:

- Read the code at the anchor before writing the sentence. The function's own
  body, its callee's prototype, the test that pins it, or the spec passage its
  banner cites - in that order of preference.
- `prose=y` rows are migrations: the existing words (the `(in)`/`(out)`
  vocabulary, the "ownership transfers" note) move into tags; nothing is
  dropped, and a `CONTRADICTORY` row says what the old text got wrong.
- A tag is never written to satisfy a checker. No `@return` on void, no
  `@param` for a name the signature lacks, no `@brief` that repeats the
  identifier.
- Public surface and anything in `include/tormin/tormin.h`: TWO independent
  workers, then `doc_check.py A.csv . --against B.csv`; adjudicate every
  clash/only row against the code, not by majority.
- Merge with `doc_check.py --merge ROUND`: it refuses to write when two rows
  claim one entity differently.

## Phase 4 - Apply (transactional, per file)

`apply_doc.py ROUND/decisions.csv . --dry` first, then for real. The engine
contract is in its docstring; the load-bearing promises: comment regions only
(an attached doc block or untagged prose is REPLACED, otherwise a block is
inserted above the declaration at its own indent, or appended in `/**< */`
form where the dialect puts a brief); per-file validation (entity present,
decl_line matches the pristine tree, anchors resolve, `expect` matches, text
cannot close a comment) before a byte is written; the WRITE PHASE atomic -
every planned file is opened in a preflight first, so a mixed
documented/pristine tree cannot exist. The output gate is the **token-identity
proof**: with the comments removed, the file is byte-identical to what it was
(both the token stream and the non-comment character stream). That is the
inverse of readability's `token_check`. A file that fails any validation is
left intact and the reason goes to `apply.log` + §4.

Then FORMAT the round's files (`apply_doc.py --format --clang-format PATH`, or
`clang-format -i` over the paths `apply.log` names). This is not cosmetic:
a trailing comment joins or splits an `AlignConsecutiveDeclarations` group, so
the CODE whitespace around it changes and `scripts/ci.ps1`'s format gate fails
on an unformatted round - round 1 measured 31 drift lines on 8 files before
the formatter ran, 0 after. The engine wraps at 80 and clang-format may
re-wrap;
the token proof re-runs after formatting and must still say 0 problems, and
`doc_check` re-checks the width and the anchors on the formatted bytes. Where a
citation would be reflowed off its visual line (docs/CODING_STYLE.md rule 4),
shorten the entry so the page stays whole — never let the formatter carry a
spec link away from the claim it cites.

## Phase 5 - Verify (cheap first, evidence pasted; order in verification.md)

Token identity → `doc_check` structural → inventory recount (`none` and
`partial` must be 0 outside the exclusion matrix; the `exempt` count is
printed, not hidden) → doxygen with `WARN_AS_ERROR` if the binary exists,
otherwise an `EVIDENCE DEGRADED` line in §4 → ONE cycle of
`scripts/ci.ps1` (build + unit + integ + format/naming gates). Numbers come
from `report_skeleton.py`, never from memory. "It is green" in prose is not
evidence.

## Output contract (every run ends with both)

1. `report.txt` - §0 metadata and totals; §1 surface inventory (per file and
   class, generated); §2 audit table (grouped by entity+kind+verdict, at most
   three anchors each); §3 per-file summary of what was written; §4
   divergences, decisions D1-D4, degraded evidence; §5 pasted verification
   evidence.
2. `decisions.csv` - machine truth; the report and the NEXT round derive from
   it. Ship a report without the CSV: silence reads as coverage.

## Harness adapters

- Fan-out: DSH `subagent`/workflow, Claude Code Task tool, sequential loop
  otherwise - the merge step exists so a fan-out never hand-concatenates two
  ledgers.
- Deterministic passes: the five scripts, any harness or bare CI (POSIX-
  independent, run with the project Python; `selftest.py` needs no repo and no
  doxygen).
- Loading: DSH scans `.agents/skills` roots; Claude Code reads the same
  SKILL.md format under `.claude/skills`; elsewhere point `AGENTS.md` here.
