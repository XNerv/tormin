# Detection family: identifier-classes — THE DECISION TABLE (owner)

One mechanical rulebook so two auditors (or two rounds) classify the same
occurrence the same way. Length is irrelevant: the table decides a 1-char
name exactly as it decides `recognized`; a cited short name beats an
uncited long one. A verdict is binary: KEEP row + citation, or RENAME.

## KEEP table (citations are part of the verdict, not decoration)
- **K1 protocol notation** — a letter from a spec formula THIS file
  implements. Citation: spec file:section/line, the same role at THIS site,
  case-aware. The catalog in protocol-notation.md only says WHERE to look;
  resemblance to the catalog is not a verdict — the file must cite the
  passage.
- **K2 crypto/math symbol** — single letters in formula role (typical set:
  k m c p q g e d x y z t r s l u v a b inv, A-H ranges). Citation: the
  mirrored formula (code comment or spec passage); qualifies only where the
  symbol plays THAT formula role at that site.
- **K3 loop control** — `i`, `j`, `k` as the controlling variable of a
  single for/while whose body uses it only to walk that loop (hoisted C90
  declarations included). A counter reused across loop phases, or a
  SEMANTIC cursor (walks document fields; indexes a second array), gets a
  role name from the project vocabulary (`pos`, `cur`, `offset`, `end`,
  `oct`...) — NEVER the truncated `off`; struct-qualified `.off`
  members are exempt (the ambiguity is in the bare name).
- **K4 language idiom** — `a`/`b` only as qsort-comparator formals; `f`
  only as a FILE* local whose whole life is one open/close pair within
  <=10 lines (else `fp`); formal parameter names inside macro definitions
  (site arguments judged separately); `tmp` as the swap/scratch local of a
  classic in-place algorithm (Fisher-Yates, temp-path buffer).
- **K5 project convention** — citation: CODING_STYLE/GLOSSARY/ADR entry
  quoted (e.g. `n` reserved for byte/element counts).

## Rename test (length >= 2, everything not KEPT)
Binary: does the name state the entity role to a reader who has NOT seen
the function? Failure modes in order of damage:
1. **MISLABELS** — name contradicts the entity (`rc` holding a
   recognized-flag; `err` holding a byte count). Read the PROTOTYPE of the
   callee: the real entity name lives in the API header parameter list.
2. **SYNONYM DRIFT** — one concept, two names in one file (`cons` vs
   `consensus` for the same parsed doc). Decide per scope, keep the live
   one, record the collision rule.
3. **PLACEHOLDER PILE-UP** — `tmp`, `buf2`, `data` carrying distinct roles.
   The inventory `flags` column (regex owned by profile
   `placeholder_flags.regex`) pre-points every placeholder-shaped name:
   confirm or clear each flagged row — a flag is a pointer, never a verdict.
4. **STYLE DRIFT** — camelCase/kebab/PascalCase in a snake_case project
   (function and struct names included).

## Naming sources (priority for the renamed name)
1. spec token for spec-named entities (fidelity rules: glossary-members.md);
2. project glossary entry — EXACT concept match, cite the entry;
3. common C role noun (snake_case: `written`/`cursor`/`slot`/`params`/
   `addr`/`offset`/`len`; `rc` only for real return codes);
4. a name already alive in the file (consistency beats invention; document
   the alternatives chosen on collision).

## Patterns to look for
- Build the aggregate view from `inventory.csv`: group by (file, name, kind)
  and sort by occurrences — judgment time follows the power law, but
  singletons get one-line verdicts, never silence.
- Multi-role letters: the SAME character denotes different entities per
  function (`b` = buffer here, byte-array there; `l` = length vs element
  count). Classify per scope, never per letter; a global find-replace is a
  defect generator.
- Nested scope trap: two `int r` in sibling blocks of one function —
  rename by the LEXICAL scope of each declaration, never the whole
  function from the first decl found.
- Same name, several entities in one file (the mocknet `data` story):
  split into per-entity rows with `range` — one blanket file rule renames
  all of them and mislabels every entity but one.

## Confirming evidence required
Per verdict: name, kind, scope (function/blocks), declared type or callee
prototype line, and the KEEP row + citation — or the naming source used.
A stranger must be able to re-derive the row from the tree alone.

## Common false positives
- Treating UPPERCASE as spec notation: handles and fixtures wear the
  costume (`R` for a local relay). Only the site-by-site spec passage
  decides; no passage, no KEEP.
- Treating a spec DATA table (alphabet, constants vector) as notation: the
  spec documents it expanded; name it `alpha`/`k_<name>`-style, not a
  lone letter.
- "It compiles and tests pass, so the rename preserved the entity" — see
  verification.md: tests pass through entity mislabels all the time.
