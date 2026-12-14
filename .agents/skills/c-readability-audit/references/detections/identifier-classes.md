# Detection family: identifier-classes (the decision table applied)

## Purpose
One mechanical rulebook for every identifier verdict, so two auditors (or two
rounds) classify the same occurrence the same way. Length is irrelevant;
context decides.

## Patterns to look for
- Build the aggregate view from `inventory.csv`: group by (file, name, kind) and
  sort by occurrence count — judgment time follows the power law, but DO NOT skip
  singletons silently; they get one-line verdicts (rarity rule from the profile).
- For 1-char names: check the KEEP table K1/K2 first (citation required —
  the file's own spec anchor or the mirrored formula), then K3 (controlling
  variable of a single for/while — hoisted C90 declarations included —
  whose body uses it only to walk that loop; a counter shared by loop phases
  or a SEMANTIC cursor walking fields/indexing a second array is renamed to a
  role name from the project vocabulary — `pos`/`cur` (walkers), `offset`
  (byte distance; NEVER the truncated `off`, which reads as the boolean off;
  struct-qualified members like `.off` are exempt), `end`, `oct`...), then K4 (comparator/macro/FILE
  formals; `tmp` as the swap/scratch of a classic in-place algorithm), then
  K5 (project convention: `n` for byte counts). Anything left goes to RENAME.
- For ≥2-char names, run the binary role test ("states the entity to an
  outsider?"). The classic failures to hunt, in order of damage:
  1. MISLABELS — name contradicts the entity (`rc` holding a recognized-flag;
     `err` holding a byte count). Read the PROTOTYPE of the callee: the real
     entity name lives in the API header parameter list.
  2. SYNONYM DRIFT — same concept, two names in one file (`cons` vs `consensus`
     when both denote the parsed consensus doc in one scenario; decide per
     scope, keep the live one, record the collision rule).
  3. PLACEHOLDER PILE-UP — `tmp`, `buf2`, `data1`, `val` carrying distinct roles.
  4. STYLE DRIFT — camelCase/kebab/PascalCase in a snake_case project
     (function/struct names included).
- Multi-role letters: the SAME character denotes different entities per function
  (`b` = buffer here, byte-array there, `l` = length here, ℓ there). Classify per
  scope, never per letter; a global find-replace is a defect generator.
- Nested scope trap: two `int r` in sibling blocks of one function — rename by
  the LEXICAL scope of each declaration, never "the whole function" from the
  first decl found.

## Confirming evidence required
Per verdict: name, kind, scope (function/blocks), declared type or callee
prototype line, and the KEEP row + citation — or the naming source used for the
new name. The verdict line in `decisions.csv` must let a stranger re-derive the
decision from the tree alone.

## Common false positives
- Treating uppercase as spec notation: harness fixtures wear the costume (`R` for
  a local relay). Site-by-site passage decides; no passage → rename.
- Treating a spec DATA table (alphabet, constants vector) as notation: the spec
  documents it expanded; name it `alpha`/`k_<name>`-style, not a lone letter.
- "It compiles and tests pass, so the rename preserved the entity." Tests pass
  through wrong-entity renames all the time; run the token check + review
  guards/free-paths/loop-indices on the diff.
