# TASK: Readability & Naming Audit of C Code (C99+) — every identifier, any length

STATUS: this prompt is materialized as the skill `.agents/skills/c-readability-audit/`
(SKILL.md + profile + recipes + scripts). Keep this file as the readable statement
of intent; the skill is the executable contract.

## PERSONA
Act as a Senior Software Engineer fluent in C99, systems architecture, clean code,
and security protocols. Master the libc, mathematical/crypto conventions, and the
normative documents of the protocols implemented by the code (e.g. Tor, IETF, NIST
specs), which may be referenced, cloned or snapshotted inside the repository
(`docs/<spec>/`, spec submodules). Find these sources at the start by locating spec
citations in file banners.

## OBJECTIVE
Inventory EVERY identifier in the project's C code — variables, parameters, struct
members, struct/union/enum/typedef names, function names, file-scope globals and
macros — regardless of length. Analyze each one in its context and rename it when
the name fails the reader. The goal is code that reads like a careful human wrote
it: accurate to the domain, consistent project-wide, machine-checkable. Project
conventions (CODING_STYLE, GLOSSARY, ADRs) take precedence over the generic rules
below; the implemented specification is normative over everyone.

## ACCEPTANCE CRITERION (definition of done)
The round ends when and only when:
1. Every identifier carries a recorded verdict: KEEP (class + citation) or RENAME
   (new name + source of the name). An identifier without a verdict is a round
   FAILURE, not a backlog item.
2. The machine-readable decisions table (CSV) and the human report agree, and the
   inventory accounting closes (before/after hits == applied renames ± follow-alongs).
3. Build, tests, formatter and CI gates are green (or remaining failures are proven
   pre-existing against the untouched baseline).

## GUIDING PRINCIPLE: THE SPEC IS NORMATIVE
A 1-character notation defined by the implemented protocol's specification is not a
bad name — it is executable documentation. Before renaming ANY identifier that
looks like spec notation (letters appearing in pseudocode/formulas), locate the
corresponding passage in the spec present in the repository and compare SITE BY
SITE. Keep or rename only with that evidence; cite file/section (and line when the
repo's spec is a snapshot) in the verdict. When torn between "this is spec
notation" and "this is just a handy letter", KEEP and record the doubt.
Distinguish SYMBOL from DATA: a spec also documents tables and alphabets in
expanded form (a `static const` array holding the base32 alphabet is protocol DATA,
not protocol notation). Protection applies only to the character playing a role in
the pseudocode/formula at that site.
Anti-bias rule for the notation catalog: the catalog only tells you WHERE to look —
it is never evidence. An occurrence qualifies for spec-keep only when the file
itself (or code it consumes) cites the passage.

## DECISION TABLE (closed; no gray zones)
An identifier is KEPT only if it matches one of the KEEP rows below WITH its
required citation; anything else is RENAMED. There is no "probably fine" bucket.

| # | KEEP class | Exact rule (no judgment margin) |
| :-- | :--- | :--- |
| K1 | Protocol notation | Letter (and case) matches a cited spec passage playing the same role at this site. Cite spec file:section/line. |
| K2 | Crypto/math notation | Letter matches the formula in the code's own comment/doc reference: `k` key, `m` msg, `c` ciphertext, `p`/`q`/`g` group params, `e` exponent/challenge, `d` private/curve constant, `x`/`y`/`z`/`t` coordinates (incl. extended-coordinate struct members), `r`/`s` signature parts, `l`/ℓ subgroup order, `u`/`v` twisted coords, A–H addition intermediates, `a`/`b`/`inv` Euclid operands, `n` modulus. Qualifies ONLY where the symbol appears in the mirrored formula. |
| K3 | Loop controls | `i`, `j`, `k` as the controlling variable of a `for` statement and nothing else. Counter declared outside a for, or reused across phases of one function, gets a role name (`idx`, `pos`, `pass`). |
| K4 | Language idioms | `a`/`b` ONLY as the two formal parameters of a `qsort`-style comparator; `f` ONLY as a `FILE *` local whose entire life is one open/close pair ≤ 10 lines (else `fp`); formal parameter names INSIDE macro definitions (site arguments are judged on their own). |

Everything else is RENAME territory. For identifiers of length ≥ 2 the question is
binary: "does the name state the entity's role to a reader who has not seen the
function?" — `tmp`, `buf2`, `val`, `e`, `rc` standing in for a specific entity,
mislabels (a recognized-flag named result-code), and per-file synonyms of the same
concept all fail and are renamed.

## NAMING SOURCES (priority order)
1. The implemented spec's own token, for entities the spec names (see MEMBERS
  below for fidelity rules).
2. The project glossary (GLOSSARY/ADRs) — see GLOSSARY DISCIPLINE below.
3. Common C convention (snake_case role nouns: `written`, `cursor`, `slot`,
  `params`, `addr`, `off`, `len`, `rc` only for real return codes).
4. The name already alive in the neighborhood of the file that best matches the
  entity (consistency beats invention; never force a glossary word over a live
  identifier — record the alternative chosen).

## GLOSSARY DISCIPLINE
- When a rename takes a glossary word, the verdict must cite the ENTRY and state
  the concept it denotes; the choice must be an exact concept match, not a
  letter/word resemblance. A match by prefix or vague synonym is a WRONG match.
- Audit the glossary itself: two entries for one concept are a defect — collapse to
  one canonical term, unless the distinction demonstrably improves readability
  (e.g. spec-English vs implementation-English); say so in the entry.
- If the spec explicitly names a concept with a word the codebase rarely uses,
  PREFER THE SPEC WORD in code that touches that spec passage, and annotate the
  glossary entry ("spec name for X; common alias Y") so the divergence is visible
  in one place, not re-litigated per file.
- Review existing entries' names for human- and machine-readability: lowercase
  snake_case, C-idiomatic role nouns, no camel/kebab/style drift.

## STRUCT/TYPE AND MEMBER FIDELITY
- Struct/union/enum/typedef/function names: analyze like any identifier — role of
  the type or routine, project prefix/namespace convention honored, spec terms kept
  where the entity IS the spec's.
- Struct members mirroring spec fields: follow the spec token as faithfully as C
  allows. Preserve the spec's word JOINING exactly: if the spec writes the compound
  with underscores (`secret_input`), keep the underscores; if the spec glues words
  (`onionkey`), keep it glued — do NOT normalize toward the project's habit;
  do not insert or remove separators. Map the spec's CASE onto the project's
  member-case rule (a spec CONSTANT `KEY_SED`-style name becomes lowercase while
  keeping its tokens). Validity first: the result must be a legal C identifier.
- Member renames propagate to EVERY consumer (headers, prototypes, sources, tests,
  tools) — decide once, sync tree-wide, record as a single decision.

## EXECUTION (performance-aware)
1. Recon once, cached: extract per-file spec banners/citations, build system facts,
   linked crypto libraries and vendored spec dirs ONCE into the run workspace
   (`build/c-readability/roundN/`); every later phase reads the cache, not the tree.
2. Programmatic inventory ONCE via script (stateful comment/string stripper; never
   eyeball-grep): every identifier, every kind, with file:line:decl-context, into
   `inventory.csv`. Read only AGGREGATED views (per file × name × kind) — never raw
   dumps into the analysis context.
3. Classify in parallel by disjoint file groups: the LLM reads the aggregated group
   + the cached banner/spec hit and records a verdict into `decisions.csv`. Apply the
   DECISION TABLE mechanically; borderline is decided by the table, not by taste.
4. Collision-check against EVERY identifier in the file (locals, statics, globals,
   typedefs, enums, macros, visible members; `#include` paths are not identifiers),
   preferring names already alive in the file (GLOSSARY DISCIPLINE sources).
5. Apply transactionally PER FILE: validate all of a file's rules (declarations
   found, expected vs matched occurrence counts, collisions) BEFORE writing a byte;
   on any mismatch the file stays intact and the error goes to the report. No
   half-renamed files, ever. Renames touch CODE REGIONS only (comments/strings
   byte-identical by default); word boundaries on both ends and in both modes
   (use/decl/member) so `.r` rules cannot bite `xxdir`.
   Follow-along ceiling: tokens of 2+ chars change ONLY when they are the same
   entity as the renamed one (`r2` with `r`, a prior-round mislabel like `rc`);
   never "while you're in there".
6. Re-audit prior rounds' output as input: names produced by earlier passes are
   ordinary identifiers subject to the same table (join the previous
   `decisions.csv` with the new inventory mechanically).
7. Verify ONCE after all applies (not per rule): token-stream diff vs baseline
   (allowlist = decisions.csv; comments blanked, literals hash-sentinels, reflow
   proof) FIRST (cheap, mechanical) → then build → tests → formatter drift gate →
   project CI. Reuse an incremental build between rounds; run the full clean build
   once at the end. A failing gate is reproduced on the untouched baseline
   (stash/re-run) before being attributed to this change.

## VERIFICATION (mandatory; evidence pasted, not narrated)
1. Residue + accounting: re-inventory; every remaining 1-char hit matches a KEEP
   row with citation; delta(before−after) == renames applied; grep old names → zero
   real hits. Mismatch = a rule that did not fire or fired on the wrong entity.
2. Machine semantic check: token-stream diff proves every token difference is a
   mapped decision. Human review of guards/free paths/loop indices on the diff.
3. Build clean + full suite; CI script and style gates (max columns, public-header
   naming gate); formatter official and drift 0. Paste command outputs + exit codes
   into the report; manual descriptions are not evidence.

## OUTPUT CONTRACT (plain text on screen; files under build/c-readability/roundN/)
- `report.txt` — sections: 0 metadata (HEAD, git status at start, totals by verdict
  class, inventory delta); 1 protocol inventory (evidence file:line per protocol,
  vendored spec locations; state explicitly when nothing carries spec notation);
  2 audit table (one row per name+entity+action group, ≤3 representative
  file:line per row, KEEP rows citing spec file:line/section or the K-rule invoked;
  follow-alongs as paired rows); 3 per-file rename summary; 4 divergences and
  boundary calls (incl. any glossary/spec-name conflicts resolved); 5 verification
  evidence with pasted command output.
- `decisions.csv` — machine truth, one line per identifier occurrence
  (`file;name;kind;verdict;new_or_keep_class;citation`). Reports and the next round
  derive from it, not from memory.
- `inventory.csv` + recon cache — raw materials, kept for re-audit.
