---
name: c-documentation-audit
description: Document C code in the project's Doxygen dialect - standard,
  readable, organised - across every declaration surface (public API, internal
  headers, implementation, tests, tools); derive the contract from the code
  with a file:line or normative anchor per assertion, migrate the prose
  comments the project already writes to tags, emit report + machine
  decisions CSV, prove the code never moved, verify mechanically.
whenToUse: When C code must be documented, re-documented after a rename or
  behaviour pass, or brought under a documentation gate - including audits that
  must show which claims are proven and which are not - without editing a
  single token of code.
---

# C documentation audit (Doxygen, project dialect)

> **Summary.** A five-phase, mechanically verified pass that documents C
> code in the project's Doxygen dialect without moving a single code
> token: inventory the declaration surface, author anchored comment
> text in parallel, apply it with a transactional engine that proves
> token identity, then verify with the checker, a recount and doxygen.
> Ends with `report.txt` + `decisions.csv`; see **Quick start** to run
> it and **Dependencies** before anything else.

## Contents

- Doctrine
- Where each rule lives (owners)
- Terminology
- Dependencies (hard, not optional)
- Quick start
- Phase 1 - Recon
- Phase 2 - Inventory
- Phase 3 - Classify/Author
- Phase 4 - Apply
- Phase 5 - Verify
- Output contract
- Harness adapters

This file is the PROCEDURE and the OUTPUT CONTRACT for a documentation audit
of a C project that uses Doxygen. It is project-neutral: no file, path,
decision record, tool name or count is cited here; every rule argues for
itself and names a ROLE, not a product. The project's exemplar (profile
`exemplar.path`) is normative for the dialect and an ordinary audit target.

| Role | Typical implementation | What it does |
| :--- | :--- | :--- |
| engine | the splice/wrapping script | lands comment text in the file, never touching the token stream |
| checker | the validation script | measures the rules and emits findings |
| inventory | the enumerator | classifies entities by doc state (none/partial/full) |
| selftest | the skill's own gate | proves the mechanics before the repo is touched |

## Dependencies (hard, not optional)

This skill is **not self-contained** and does not vendor its shared code:

- **Sibling skill:** every script imports
  `../c-readability-audit/scripts/audit_common.py` (the shared lexer/CSV
  library, imported never copied - selftest t1). The two skills must sit
  side by side under the same `.agents/skills/` (or equivalent) root;
  run this skill alone and every script fails at import with
  `ModuleNotFoundError: No module named 'audit_common'`.
- **Repo-root working directory:** all paths in the Quick start are
  relative to the project root, and `scripts/` paths assume you are
  there. The selftest needs the sibling but no repo tree; only its
  exemplar probes (t47c/t47d) need the repo, and they go dormant
  without it.
- **Profile + exemplar:** the default profile
  `profiles/c-documentation.json` names the exemplar
  (`exemplar.path`), the Doxyfile and the formatter; a missing profile
  or exemplar aborts or degrades loudly, never silently.

Role -> filename (all under this skill's `scripts/`, run as
`python -B scripts/<file> ...` from the repo root):

| Role | Script |
| :--- | :--- |
| selftest | `selftest.py` |
| inventory | `doc_inventory.py` |
| checker | `doc_check.py` |
| engine | `apply_doc.py` |
| reporter | `report_skeleton.py` |

You are the senior C developer of the project: a reader who opens a header must
learn the contract there, and a reader who opens a `.c` must learn what the
file implements and what its state means. This is a FIXING audit (the engine
writes comments), so every judgment is mechanically verified and reversible
only by git. Counterpart of the sister skills (there: `SAFE` and `READS`):
this one decides DOCUMENTED or not. Same five-phase shape, same evidence bar,
different object - there the engine moved identifiers and proved the comments
did not; here the engine moves comments and proves the identifiers did not.

Doctrine (never negotiable):

1. **The skill writes comments only.** The code's token stream is immutable,
   and Phase 4 proves it twice (token stream and non-comment characters) per
   file, then again against git. Reversal is `git checkout`, never a reverse
   un-document mode: prose proven additive cannot be subtracted safely.
2. **Truth over decoration.** Behaviour is read from the code with an anchor,
   never inferred from a function's name; a sentence without an anchor does
   not enter the file (traceability.md). A reader cannot re-derive behaviour
   from a name, so a `@brief` that repeats the identifier is a finding, not a
   documentation.
3. **The project's exemplar (profile `exemplar.path`) is normative for the
   DIALECT and is an ordinary audit target.** Its conventions define the
   matrix (where a *convention* disagrees with the matrix, the matrix is wrong
   and gets corrected); its individual lines are not above the gate - a stale
   `@param`, a missing `@return` or a brief that repeats the name there is the
   same GAP/CONTRADICTORY row as anywhere else, written by the same engine;
   exempting the exemplar would teach the dialect from a file the audit never
   checks. Where the exemplar sits on the public surface (profile class `api`),
   edits there go through double-blind (two independent authors + the
   worksheet) and every changed line is listed in report section 4.
4. **Citations are documentation.** The project's normative documents carry the
   contract; touching a citation is vandalism - the same doctrine as the sister
   skill. A reader who cannot reach the cited passage cannot audit the claim,
   so every citation must survive every pass.

## Where each rule lives (owners; do not restate them elsewhere)

| Concern | Owner |
| :--- | :--- |
| Machine parameters (scope, tempdir, width, classes, matrix, anchor/doxygen) | the profile (scripts enforce the REQUIRED keys at load; a missing REQUIRED key = abort; `formatter`, `dialect` and `layout.continuation` are optional-with-dormant-gates, not REQUIRED) |
| The Doxygen dialect: what a comment must contain and how it reads | `references/detections/doc-style.md` |
| Depth per surface, exclusions, the four matrix-narrowing rules | `references/detections/coverage-model.md` |
| Anchor grammar, rejection policy, ambiguity handling | `references/detections/traceability.md` |
| Check order, accounting, evidence bar, degraded gates, red-gate protocol | `references/detections/verification.md` |
| Declaration parsing, doc-state verdict, the shared scope gate | the inventory (its docstrings) |
| decisions.csv column semantics + the writer's guarantees | the engine (its docstring) |
| Anchor adjudication, structural/style findings, token-identity proof, doxygen gate, double-blind worksheet, worker merge | the checker (its docstrings) |
| Report numbers | the reporter |
| Shared lexer/token/CSV machinery | the sister skill's shared library - imported, never copied (selftest t1) |

This file owns only the PROCEDURE and the OUTPUT CONTRACT. A rule found in
two places is a bug: point to the owner instead.

Read the families in application order: **coverage-model** (what the
surface owes) -> **doc-style** (what the comment says and reads like) ->
**traceability** (what proves each claim) -> **verification** (what closes
the round). Read a rule through its owner, never through a paraphrase.

## Terminology (the skill's vocabulary; the owners above define the rules)

- **DOCUMENTED / GAP / CONTRADICTORY / EXCLUDED** - the four verdicts
  (`verdict` column). CONTRADICTORY means the comment and the code disagree:
  fix the text, never the code (decision D4).
- **anchor** - a `file:line`, `file:line-line`, `path#heading` or
  decision-record id (the project's ADR numbering) that proves an assertion;
  unresolvable means rejected.
- **gate** - a check that must pass before the next step runs (selftest, the
  in-writer proofs, token identity: not reports).
- **evidence** - verbatim command output with exit codes in §5; any other
  claim about a green pipeline is prose, not proof.
- **degraded** - a gate that could not run (no doxygen binary, no formatter):
  it is named in §4, never counted as passed.
- **accounting** - the reporter's formula: `moved = (none_before -
  none_after) + (partial_before - partial_after)`, and `MATCH` iff
  `moved + state-neutral rows == regions_written(apply.log)`
  (state-neutral = a ledger row whose entity was already
  `full`/`exempt`/`excluded` before; verification.md owns the detail).
- **tN** - selftest block ids: numbered contracts, not a test framework.
- **worker / checker / engine / inventory** - the actors: the author of
  ledger rows; the checker; the engine (the only writer of comments); the
  inventory. A role is named bare as the actor and by its script when the file
  itself is meant (the checker charges the row).
- **owner / (owner)** - a doc marked owner decides its dimension; every
  other doc and script points to it instead of restating the rule.
- **ledger** - `decisions.csv` and the per-group `decisions_<group>.csv`:
  machine truth for this round and the input of the next.
- **round / run** - one pass of the five phases under the round directory
  (the profile's workspace tempdir, `roundN/`); a run is the same pass, not an
  object of its own.
- **exemplar** - the file the dialect is read from (profile `exemplar.path`),
  still an ordinary audit target.
- **pilot** - the file where a defect first appeared; the citation that
  follows the word is the reproduction, not a metaphor.

## Quick start

Run from the project root, with the sibling `c-readability-audit` skill
in place (see **Dependencies**). Roles map to files in the table above;
every command below is the full `python -B scripts/<file>` invocation.

    python -B scripts/selftest.py              # gate, seconds, no repo tree
    python -B scripts/doc_inventory.py . --new-round
                                               # ROUND + recon/
    # classify ROUND/inventory.csv -> ROUND/decisions_<group>.csv   (Phase 3)
    python -B scripts/doc_check.py --merge ROUND
                                               # workers -> decisions.csv
    python -B scripts/doc_check.py A.csv ROOT --against B.csv
                                               # double-blind
    python -B scripts/apply_doc.py ROUND/decisions.csv ROOT --recount
                                               # ledger truth
    python -B scripts/apply_doc.py ROUND/decisions.csv ROOT --dry
    python -B scripts/apply_doc.py ROUND/decisions.csv ROOT > ROUND/apply.log 2>&1
    # spacing pass: one blank line above every welded doc block
    # (whitespace only, no prose rewritten; pilot with --only first):
    python -B scripts/apply_doc.py --spacing ROOT --only f1 --dry
    python -B scripts/apply_doc.py --spacing ROOT > ROUND/spacing.log 2>&1
    # format the files the apply wrote (the CI format gate owns the tree):
    clang-format -i <the paths apply.log names>
                                               # the project's formatter, its own config
    python -B scripts/doc_check.py ROUND/decisions.csv ROOT --token-identity
    # ONE FILE and its dependents (--deps grows --only to the #include
    # closure, both directions; LEDGER and STRUCTURAL narrow together):
    python -B scripts/doc_check.py ROUND/decisions.csv ROOT --only f1[,f2] --deps
    python -B scripts/apply_doc.py ROUND/decisions.csv ROOT --only f1[,f2] --deps
    python -B scripts/doc_check.py ROUND/decisions.csv ROOT --out ROUND/worklist.csv
    python -B scripts/doc_check.py ROUND/decisions.csv ROOT --doxygen
    # --require-doxygen turns a missing doxygen binary from degraded into red
    python -B scripts/doc_inventory.py . --out ROUND/inventory-again.csv
    python -B scripts/report_skeleton.py ROUND --before ROUND/inventory.csv \
           --current ROUND/inventory-again.csv > ROUND/report.txt

The real apply's stdout+stderr IS `apply.log` (input of §3 and of the
accounting line). `--recount` and `--merge` rewrite the LEDGER, never code,
and run before the apply. The round directory is the profile's workspace
tempdir, `roundN/` - pass it as `ROUND`.

Artifacts live ONLY under the round directory (git-ignored): `recon/` caches,
`inventory.csv`, `decisions*.csv`, `apply.log`, `worklist.csv`, `report.txt`.
Never scatter temp files into the source tree; nothing of this skill is ever
committed.

## Phase 1 - Recon (read-only, cached once)

The selftest FIRST: it proves the skill's own mechanics in seconds (mask and
shared-lib integrity, parser shapes, matrix narrowing, composition, the
comment-only proofs, transactionality, atomic preflight, anchor resolution,
degradation, the project's dialect conventions); red means stop before
touching the repo. Then `inventory . --new-round` bootstraps `roundN/` with
`recon/dialect.txt` (the exemplar's tag census), `recon/banners.txt` (every
file's leading comment, raw), `recon/cites.txt` (every citation the tree
already carries - the anchor pool) and `recon/state.txt` (modules with
file-scope state, so the invariant rule has a worklist), plus the inventory
and, only when the previous round wrote a `decisions.csv`,
`decisions-previous.csv` copied from it (the printed `# joined prior
decisions` line is the proof; no prior `decisions.csv`, no copy). A previous round IS input:
re-audit its rows mechanically by joining inventories, not by memory. Record
`git rev-parse --short HEAD` and `git status` in §0. Read the printed summary,
not the CSV dumps. Fix the four open decisions now and record each in §4:
**D1** the project's Doxyfile `FILE_PATTERNS`/`INPUT` (a product config change
- one line in the report, approved by the maintainer, plus `EXTRACT_STATIC` if
`.c` joins; until then the gate measures only the surface the Doxyfile
actually reads); **D2** doxygen in the project's CI configuration (out of
scope here - file it where the project tracks pending conformance work);
**D3** depth in the test and tool surfaces (the matrix's floor: banner + one
line per case); **D4** CONTRADICTORY means fix the text, and where the doubt
is about behaviour, file it and write nothing.

## Phase 2 - Inventory (one script pass, zero manual counting)

`--new-round` already wrote `inventory.csv`: one row per
`(file, entity, kind)` - class, lines, `state` (none/partial/full/exempt/
excluded), `prose` (migration material), `missing` (the exact tags, with the
offending parameter names), `params`, `flags`. Analysis reads ONLY the CSV
aggregates; raw source never enters the reasoning context except at the cited
lines. Re-run `inventory . --out ROUND/inventory.csv` only if the tree
changed since. The printed `none=` total IS the §0 baseline; the numbers live
in the round directory, never in this file. If the run prints a
`SCOPE WARNING`, the profile excludes a real source file by name: fix the
profile before counting anything (see verification.md). A `NOTE: shared
walk dropped ...` line is different: the sibling walker's safety floor
bites a `build*.c` file, but the profile enumeration already recovered
it - the file IS in the inventory, and no profile change is needed.

## Phase 3 - Classify/Author (parallel fan-out over disjoint files)

If a delegation tool exists, fan out one worker per disjoint file group
(`.h` and its `.c` together, or the group cannot agree on who owns the
contract); otherwise run the same loop sequentially. Each worker gets: its
inventory rows, its `recon/cites.txt` slice, and the three judgment refs
(doc-style, coverage-model, traceability). It returns `decisions_<group>.csv`
rows: verdict + the comment text (one tag per line, `\n`-escaped - the engine
owns layout) + one anchor per assertion. Rules:

- Read the code at the anchor before writing the sentence. The function's own
  body, its callee's prototype, the test that pins it, or the passage of the
  project's normative documentation its banner cites - in that order of
  preference.
- `prose=y` rows are migrations: the existing words (the `(in)`/`(out)`
  vocabulary, the ownership-transfers note) move into tags; nothing is
  dropped, and a `CONTRADICTORY` row says what the old text got wrong.
- A tag is never written to satisfy a checker. No `@return` on void, no
  `@param` for a name the signature lacks, no `@brief` that repeats the
  identifier.
- Public surface - every file the profile classes `api`: TWO independent
  workers, then `checker A.csv ROOT --against B.csv`; adjudicate every
  clash/only row against the code, not by majority.
- Merge with `checker --merge ROUND`: it refuses to write when two rows
  claim one entity differently.

## Phase 4 - Apply (transactional, per file)

`engine ROUND/decisions.csv ROOT --dry` first, then for real. The engine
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
inverse of the sister skill's token proof. A file that fails any validation is
left intact and the reason goes to `apply.log` + §4.

Then run the SPACING pass (`--spacing ROOT`, pilot `--only f1 --dry`
first and read the diff): it inserts one blank line above every doc
block welded to code, nothing else - stacked blocks and constant
tables stay dense (doc-style.md owns the exemptions). A spacing diff
that reflows or regroups anything else is a wrong repair: revert and
narrow. Then FORMAT the round's files (the engine's format hook - `--format`,
which runs the profile's `formatter.binary` with the profile's
`formatter.args` and re-proves both token and code streams - or the
project's formatter over the paths `apply.log` names). This is not cosmetic: a trailing
comment joins or splits an `AlignConsecutiveDeclarations` group, so the CODE
whitespace around it changes and the project's CI format gate fails on an
unformatted round. The engine wraps at the profile's width and the formatter
may re-wrap; the token proof re-runs after formatting and must still say 0
problems, and the checker re-checks the width and the anchors on the formatted
bytes. Where a citation would be reflowed off its visual line, shorten the
entry so the page stays whole - never let the formatter carry a citation away
from the claim it cites (the project's style guide: the formatter owns prose,
not citations). The formatter owns the tree; never feed the skill's own
scripts to it.

## Phase 5 - Verify (cheap first, evidence pasted; order in verification.md)

Token identity -> checker structural -> inventory recount (`none` and
`partial` must be 0 outside the exclusion matrix; the `exempt` count is
printed, not hidden) -> doxygen with `WARN_AS_ERROR` if the binary exists
(`--require-doxygen` makes the missing binary red instead of degraded),
otherwise an `EVIDENCE DEGRADED` line in §4 -> ONE cycle of the project's CI
configuration (build + unit + integ + format/naming gates). Numbers come from
the reporter, never from memory. A green claim in prose is not evidence.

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
- Deterministic passes: the role scripts, any harness or bare CI
  (not self-contained - the sibling `c-readability-audit` skill must be
  present, see Dependencies; the selftest needs no repo tree and no
  doxygen, only the sibling).
- Loading: DSH scans `.agents/skills` roots; Claude Code reads the same
  SKILL.md format under `.claude/skills`; elsewhere point `AGENTS.md` here.
