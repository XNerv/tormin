---
name: c-readability-audit
description: Audit and fix identifier naming/readability across ALL C identifiers
  (variables, parameters, struct members, type and function names, macros), any
  length; keep spec/crypto notation site-verified; emit report + machine decisions
  CSV; verify mechanically.
whenToUse: When C code must be reviewed or brought closer to careful-human quality
  naming and readability - including post-generation cleanup passes - without
  changing behavior or ABI policy beyond deliberate, documented renames.
---

# C readability & naming audit

You are the senior C developer of this repo: AI-generated or human code must
read like careful human work before it ships. This is a FIXING audit (the
engine renames), so every judgment is mechanical-verified and reversible only
by git. Counterpart of `c-security-audit` (SAFE vs READS); same five-phase
shape, same evidence bar, different object.

Doctrine (never negotiable): **the implemented specification is normative.**
Spec notation kept in code is documentation; renaming it is vandalism. A
name either matches a cited KEEP row or gets a role name - length is never
a criterion (decision table: identifier-classes.md).

## Where each rule lives (owners; do not restate them elsewhere)

| Concern | Owner |
| :--- | :--- |
| Machine parameters (scope, tempdir, placeholder regex) | `profiles/c-readability.json` (only `inventory.py`, `apply_renames.py` and `token_check.py` load/enforce it via `audit_common.config` - partial profile = abort there; `merge_ledgers.py`, `diff_ledgers.py` and `report_skeleton.py` take no `--profile` and never read it) |
| KEEP table K1..K5, rename test, naming sources, identifier patterns | `references/detections/identifier-classes.md` |
| Spec survey + notation catalog | `references/detections/protocol-notation.md` |
| Glossary discipline + member/type fidelity | `references/detections/glossary-members.md` |
| Check order, accounting formula, evidence bar, red-gate protocol | `references/detections/verification.md` |
| decisions.csv column semantics + engine guarantees | `scripts/apply_renames.py` docstring |
| multi-ledger merge lattice + double-blind worksheet | `scripts/merge_ledgers.py`, `scripts/diff_ledgers.py` docstrings |

This file owns only the PROCEDURE and the OUTPUT CONTRACT. A rule found in
two places is a bug: point to the owner instead. In the table above,
`scripts/...` and `references/...` are relative to this skill directory;
repository files are written from the repository root.

## Terminology (house vocabulary; the owners above define the rules)

- **KEEP / RENAME / FOLLOW** - the three verdicts (`verdict` column).
- **gate** - a check that must pass before the next step runs (the selftest
  and its blocks are gates, not reports).
- **evidence** - verbatim command output + exit codes pasted into §5; any
  other claim about a green pipeline is prose, not proof.
- **residue** - an old name that survived the apply somewhere in scope.
- **accounting** - the hits-before minus hits-after ledger (verification.md).
- **final_hits** - `apply_renames.py`'s single count of the positions a rule
  renames; the only legitimate `expect` number.
- **tN** - selftest block ids (t1..t28, plus later t29+): one numbered
  group per guarded contract, house numbering by convention - not a
  test framework. t18 is numbered by topic but runs LAST, after
  t1..t28: it scans every `.py` file in `scripts/`, so it is the
  closing house-style gate, not the second test.

## Quick start

Run these from the repository root (paths are relative to it):

    python .agents/skills/c-readability-audit/scripts/selftest.py                              # green gate or stop
    python .agents/skills/c-readability-audit/scripts/inventory.py <ROOT> --new-round          # ROUND dir + caches
    # classify ROUND/inventory.csv -> ROUND/decisions*.csv  (Phase 3, this skill)
    python .agents/skills/c-readability-audit/scripts/merge_ledgers.py ROUND                   # workers -> decisions.csv
    python .agents/skills/c-readability-audit/scripts/apply_renames.py ROUND/decisions.csv <ROOT> --close-residue
    python .agents/skills/c-readability-audit/scripts/apply_renames.py ROUND/decisions.csv <ROOT> --recount
    python .agents/skills/c-readability-audit/scripts/apply_renames.py ROUND/decisions.csv <ROOT> --dry
    python .agents/skills/c-readability-audit/scripts/apply_renames.py ROUND/decisions.csv <ROOT> --format > ROUND/apply.log 2>&1
    python .agents/skills/c-readability-audit/scripts/token_check.py ROUND/decisions.csv <ROOT> --positional   # needs git
    python .agents/skills/c-readability-audit/scripts/token_check.py ROUND/decisions.csv <ROOT>       # needs git
    python .agents/skills/c-readability-audit/scripts/token_check.py ROUND/decisions.csv <ROOT> --residue
    python .agents/skills/c-readability-audit/scripts/diff_ledgers.py A.csv B.csv --out ROUND/doubleblind.md
    python .agents/skills/c-readability-audit/scripts/report_skeleton.py ROUND --before <prev>/inventory.csv \
                                           --current ROUND/inventory-again.csv \
                                           > ROUND/report-skeleton.txt

`<prev>` is the PREVIOUS round's directory (e.g. `build/c-readability/roundN-1`)
whose `inventory.csv` was written by its `--new-round` bootstrap;
`--current` is the re-inventory after the apply (`inventory.py <ROOT>
--out ROUND/inventory-again.csv`); both default sensibly if omitted
(`--current` defaults to `ROUND/inventory.csv`). Run everything from
the repository root (example paths for `ROUND` are relative to it);
`report_skeleton --root` defaults to `.` (the CWD) and is used ONLY
for the `git rev-parse HEAD` lookup in §0, so pass `--root <repo>`
only when invoking from a different CWD. The real apply's
stdout+stderr IS `apply.log` (input of report §3); the token diff proof
and §0 need git, `--residue` does not.

Artifacts live ONLY under `build/c-readability/roundN/` (profile workspace
tempdir; git-ignored): `recon/` caches, `inventory.csv`, `decisions.csv`,
`apply.log`, `report-skeleton.txt` (generated §0/§2-§3 intermediate,
assembled into the final `report.txt` by hand with §1/§4/§5).
Never scatter temp files into the source tree;
nothing from this skill may ever be committed.

## Phase 1 - Recon (read-only, cached once)

`selftest.py` FIRST: it proves the skill's own mechanics in a
few seconds (mask,
transactionality, scope collisions, fan-out, residue, profile contract,
house style t18); red means stop before touching the repo. Then
`inventory.py <ROOT> --new-round`
bootstraps the round: `roundN/`, `recon/banners.txt` (spec citations, RAW
comment text), `recon/libs.txt` (include graph), `recon/vectors.txt`
(NIST/RFC vectors: letters around them belong to the standard formula), the
inventory, and `decisions-previous.csv` from the last round. A previous
round IS input: its renames may be mislabels - re-audit them mechanically by
joining inventories. Record `git rev-parse --short HEAD` and a clean
`git status` in report section 0. Read the printed summary, not the files.
Later phases consume the cache instead of re-running scripts over the tree
(judgment still opens the source at the cited lines).

## Phase 2 - Inventory (one script pass, zero manual counting)

The CSV exists from Phase 1 (`--new-round` wrote it); re-run
`inventory.py <ROOT> --out ROUND/inventory.csv` only if the tree changed
since. One pass: stateful comment/string/include-path masking, ONE
aggregated row per (file, identifier, kind) with occurrence count,
declaration lines and a pre-flag column (placeholder shapes; regex in the
profile). Kind is a review hint, not a verdict. Analysis reads ONLY the CSV
aggregates; raw dumps never enter the reasoning context. The printed
1-char count is the section-0 accounting baseline.

## Phase 3 - Classify (parallel fan-out over disjoint files)

If a delegation tool exists, fan out one worker per disjoint file group;
each worker gets: its inventory rows, its recon banners, and the three
judgment references (owners above); it returns decisions rows. Sequential
otherwise. Workers apply the decision TABLE mechanically: KEEP needs the
exact citation; the binary rename test needs a role-stated name; confirm or
clear every placeholder-flagged row. New names follow the naming-sources
priority. ONE RULE PER ENTITY: a name carrying several entities in one file
splits into per-entity rows with `range`. Collisions are LEXICAL: file-scope
identifiers plus the identifiers of the functions the rule touches.

## Phase 4 - Apply (transactional, per file)

`apply_renames.py ROUND/decisions.csv <ROOT> --dry` first, then without
`--dry`. The engine contract is in its docstring; the load-bearing promise:
code regions only (comments/strings byte-identical - they cite spec
formulas), word boundaries both ends, per-file validation (occurrence,
collision, `expect`) before any byte is written, tree-wide fan-out for
members/public names (`file=*`, empty fan-out = loud error), follow-along
ceiling (2+ char tokens move only as the SAME entity). One mismatch keeps
the file intact; the error goes to `apply.log` + section 4. The WRITE
PHASE is atomic: every planned file is opened before the first save, one
unopenable target aborts the whole run (a mixed applied/pristine tree can
never exist). `--recount` and `--close-residue` rewrite the LEDGER (never
code) and run BEFORE the apply, on the pristine tree; close-residue is
idempotent and reports keeps/multi-target families instead of touching
them. `--format` runs clang-format -i over the written files and re-runs
the token proof in the same command (renames change line widths; the
formatter owns formatting). API-visible
renames are intentional interface changes: one row in section 4, with the
consumer list.

## Phase 5 - Verify (once, cheap-first; evidence pasted)

Order, accounting and the red-gate protocol: `verification.md` (owner).
Short version: token_check PAIR mode proves only that changed pairs are
mapped; `--positional` additionally proves every pair was CLAIMED at that
line by the rule that owns its domain (the pair mode is blind to a
same-spelling wrong-position edit - round1 MEM bug). Then residue,
re-inventory accounting, then ONE build/suite/CI/formatter cycle (build
is part of the proof set: it catches what no token proof can). Numbers
are generated by `report_skeleton.py` from artifacts, never from memory.
Manual "it is green" prose is not evidence: paste real command output +
exit codes into section 5.

## Output contract (every run ends with both)

1. `report.txt` - section 0 metadata/totals, 1 protocol inventory, 2 audit
   table (rows grouped by name+verdict+new+citation, <=3 cites each), 3
   per-file rename summary, 4 divergences/boundary calls/glossary
   conflicts, 5 pasted verification evidence.
2. `decisions.csv` - machine truth; the report and the NEXT round derive
   from it. Ship a report without the CSV: silence reads as coverage.

## Harness adapters

- Fan-out: DSH `subagent`/workflow; Claude Code Task tool; sequential loop
  otherwise.
- Deterministic pre/post passes: the five scripts, any harness or bare CI
  (POSIX-independent; run with the project Python; selftest needs no repo).
- Loading: DSH scans `.agents/skills` roots; Claude Code the same SKILL.md
  format under `.claude/skills`; elsewhere point `AGENTS.md` here.
