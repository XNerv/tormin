---
name: c-readability-audit
description: Audit and fix identifier naming/readability across ALL C identifiers
  (variables, parameters, struct members, type and function names, macros), any
  length; keep spec/crypto notation site-verified; emit report + machine decisions
  CSV; verify mechanically.
whenToUse: When C code must be reviewed or brought closer to careful-human quality
  naming and readability — including post-generation cleanup passes — without
  changing behavior or ABI policy beyond deliberate, documented renames.
---

# C readability & naming audit

Counterpart to `c-security-audit`: that skill asks whether the code is SAFE; this
one asks whether the code READS — and then fixes it. Source of truth for scope and
thresholds: `profiles/c-readability.json`. The rulebook is split for on-demand
loading: `references/detections/identifier-classes.md` (the decision table),
`references/detections/protocol-notation.md` (spec survey + notation catalog),
`references/detections/glossary-members.md` (glossary discipline + member
fidelity), `references/detections/verification.md` (mechanical verification and
evidence). A readable prose statement of the same rules may live alongside the
project docs; this file is the executable contract.

Guiding principle (never negotiable): **the implemented specification is
normative.** Spec notation kept in code is documentation; renaming it is
vandalism. Everything NOT covered by a cited KEEP rule is fair game for a rename,
regardless of identifier length. There are no gray zones: a name either matches a
KEEP row WITH its citation, or it gets a role name from the naming-sources
priority list.

The machine flow: `inventory.py` aggregates every identifier per file/kind
(with `decl_lines` and a `flags` pre-signal column); classification writes a
separate `decisions.csv` —
schema `file;name;kind;verdict;new;citation[;scope][;range][;expect]`, where
`verdict` is `keep` (class `K1..K5` in `new` + citation) or `rename`
(`new` = chosen name; companion changes use `verdict=follow`; `range` pins
the rule to explicit lines when the brace-based function scope is unsafe;
`file=*` fans a rule tree-wide; `expect` is the count the engine must match
before writing — per-file, or tree-wide sum for `*` rows).

## Temp files — always in the build dir, skill-owned

All run artifacts live under `build/c-readability/roundN/` (auto-incremented):
`recon/` (spec-banner cache), `inventory.csv`, `decisions.csv`, `apply.log`,
`report.txt`. Never scatter temp files through the source tree or `.tmp/`;
nothing from this skill may ever be committed (the build dir is git-ignored).

## Phase 1 — Recon (read-only, cached once)

Run `scripts/selftest.py` FIRST: it proves the skill's own mechanics (mask,
transactionality, scope collisions, fan-out, residue) in <5s; a red selftest
means stop before touching the repo. Then `scripts/inventory.py ROOT
--new-round` bootstraps the round: creates `roundN/`, fills
`recon/banners.txt` (spec citations, schema `file;line;text` — raw comment
text, masks would erase the banners), `recon/libs.txt` (#include graph:
linked crypto libraries), `recon/vectors.txt` (NIST/RFC vectors — de-facto
spec: letters around them belong to the standard's formula), the inventory,
and `decisions-previous.csv` from the last round. Read the summary, not the
files: later
phases consume the cache, never re-walk the tree. Record `git rev-parse --short
HEAD` and a clean `git status` in `report.txt` §0 (the profile duplicate-key
lint runs automatically inside every script load — a hand-patched JSON can
otherwise carry a stale row that `json.load` silently drops); if a previous round's
`decisions.csv` exists under an earlier roundN, it is INPUT (prior renames can be
mislabels — re-audit them mechanically by joining inventories).

## Phase 2 — Inventory (every identifier, one script pass)

`scripts/inventory.py ROOT --out build/c-readability/roundN/inventory.csv` —
stateful comment/string/include-path stripping (multi-line blocks included),
then ONE aggregated
row per (file, identifier, kind): occurrences count + declaration lines +
pre-flag column. Kind
covers: local, param, member (uses AND struct declarations), global/static,
function, struct/union/enum/typedef tag, macro. Scope filters from the profile
(include/exclude). Analysis reads only the CSV aggregates — raw dumps must never
enter the reasoning context (performance + hallucination guard). The 1-char
count the script prints is the accounting baseline for report §0 (it matches a
direct token census of masked code — do not re-derive counts by hand).

## Phase 3 — Classify (parallel fan-out over disjoint files)

If a delegation tool is available, fan out one worker per disjoint file group
(each given: its inventory rows, its recon banners, and
`references/detections/identifier-classes.md` + `protocol-notation.md` +
`glossary-members.md`), returning `decisions.csv` rows:
`file;name;kind;verdict;new;citation`. Sequential otherwise. Every worker
must apply the DECISION TABLE mechanically — keep_rules K1..K5 require the exact
citation (spec file:line/section for K1/K2; the K-rule id otherwise). For length
≥ 2 identifiers the binary test: *does the name state the entity's role to a
reader who has not seen the function?* Mislabels, per-file synonyms, generic
placeholders all fail — the inventory's `flags` column pre-points every
placeholder-shaped name (`placeholder-flagged: N` in the header), confirm or
clear each flagged row. Renamed names follow
NAMING SOURCES priority: spec token (fidelity rules in glossary-members.md) →
glossary entry (exact concept match, cite the entry) → C-conventional role noun →
name already alive in the file. Collisions are checked LEXICALLY: file-scope
identifiers plus the names of the functions the rule touches (`#include` paths
are blanked, never counted).

## Phase 4 — Apply (transactional, per file)

`scripts/apply_renames.py DECISIONS.csv ROOT [--dry]` — engine enforces:
word-boundary substitution in code regions only (comments/strings byte-identical;
they cite spec formulas — never "fix" them); member rules match `.name`/`->name`
and struct declarations with true word ends (a `.r` rule cannot bite `xxdir`);
scope = function closure (or explicit `range`/`file`) chosen from the CSV;
`file=*` fans the rule tree-wide (empty fan-out aborts loudly);
per-file ALL rules validated (decls found, `expect`-vs-matched counts,
collisions)
BEFORE a byte is written — one mismatch keeps the file intact and the error goes
to `apply.log` + report §4. Follow-along ceiling: ≥2-char tokens move only as the
SAME entity (`r2` with `r`; a prior round's mislabel) — never opportunistic
cleanup. Struct members and public names propagate tree-wide (`file=*`: one decision, all
consumers + prototypes; record API-visible renames as intentional interface
changes in report §4).

## Phase 5 — Verify (once, cheap-first; evidence pasted)

Order is a performance decision: mechanical checks before the compiler, compiler
before CI.
1. `scripts/token_check.py DECISIONS.csv ROOT --residue` — token-stream diff
   vs baseline (accepts several CSVs; rename chains like `j->off->offset` close
   transitively) proving every difference is a mapped decision (comments
   blanked, literals hash-sentinel, reflow-proof); `--residue` mode then
   proves NO old name survives in code regions anywhere in scope. Fastest
   trust builder; run first.
   `scripts/report_skeleton.py ROUND_DIR [--before prev-inventory.csv]`
   generates report §0 (totals + accounting) and §2–§3 from the artifacts —
   numbers come from files, never from memory.
2. Re-inventory → accounting: hits delta == applied renames (± follow-alongs);
   residue grep of old names → zero real occurrences; every survivor carries a
   KEEP row with citation.
3. Clean build + full suite + project CI script + formatter drift gate. A failing
   gate is reproduced on the untouched baseline (stash/re-run) before this change
   is blamed; pre-existing failures are recorded, not fixed here.
Paste real command output + exit codes into `report.txt` §5. Manual "it's green"
prose is not evidence.

## Output contract (every run ends with both)

1. `report.txt` (§0 metadata/totals · §1 protocol inventory · §2 audit table:
   one row per name+entity+verdict group, ≤3 representative file:line per row,
   follow-alongs paired · §3 per-file rename summary · §4 divergences/boundary
   calls/glossary conflicts · §5 pasted verification evidence).
2. `decisions.csv` — machine truth; the report and the NEXT round derive from it.
   Ship a report without a CSV: silence reads as coverage.

## Myths to avoid

- "Short names are the problem." Mislabels and synonyms of ANY length hurt more
  than a cited `x` does. The table is name-length agnostic.
- "Uppercase means spec notation." Handles and fixtures wear many costumes;
  only the site-by-site spec passage decides (see anti-bias rule).
- "Glossary word available → use it." Only if the entry DEFINES this entity;
  a prefix match is a wrong match. If the glossary itself has double entries or
  unreadable names, fix the glossary (glossary-members.md) in the same pass.
- "Rename, build passes, done." Compilers never flag an entity mislabel (the
  `rc`-for-`recognized` story); the token check + diff review are the proof.
- "Clean-up rounds don't need the spec." Rounds 2+ are exactly where prior
  rounds' guesses surface; Phase 1 says join the old decisions.csv.

## Harness adapters

- Parallel classify fan-out — DSH: `subagent`/`workflow`; Claude Code: Task tool;
  AGENTS.md-only harnesses: sequential loop over file groups.
- Deterministic pre/post passes — any harness or bare CI: the five scripts
  (POSIX-independent; run with the project's Python; selftest.py needs no repo).
- Loading this skill — DSH scans `.agents/skills` roots; Claude Code uses the same
  SKILL.md format under `.claude/skills`; elsewhere point `AGENTS.md` here.
