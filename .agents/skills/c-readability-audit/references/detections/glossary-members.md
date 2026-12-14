# Detection family: glossary-members (project vocabulary + struct/type fidelity)

## Purpose
The two layers where renames silently rot: the project glossary (where names come
from) and composite data types (where names must mirror the spec). Both get
audited as first-class targets, not as reference material assumed correct.

## Patterns to look for
GLOSSARY:
- Term use audit: every rename sourced from the glossary cites the ENTRY and the
  entry's DEFINITION; the verdict stands only on an exact concept match — prefix
  resemblance (`svc` for "service member of a socket"?) is a wrong match and the
  identifier gets a different source.
- Duplicate-concept scan: cluster glossary entries by what they denote; two
  entries, one concept = defect. Collapse to one canonical term, or justify the
  split in the entry with the readability gain (e.g. spec-English vs
  implementation-English — say which code layers use which).
- Spec-alias annotation: where the spec names a concept with a word the codebase
  rarely uses, the glossary entry carries "spec name for X; common alias Y" and
  code touching the spec passage uses the spec word (K1-adjacent priority).
- Entry-name readability pass: entries themselves become lowercase snake_case
  role nouns, C-idiomatic; style drift inside the glossary propagates into code.

STRUCT/TYPE MEMBERS:
- For each struct that mirrors a spec field set, pull the field names from the
  spec passage and diff them against the members. Joining fidelity is the rule:
  spec `secret_input` keeps its underscore; spec `onionkey` stays glued; never
  normalize separators toward (or away from) the project habit — and log every
  forced deviation (C legality) under divergences.
- Case mapping: spec CONSTANT-style field names map to the project's member case
  with token order preserved.
- Type names / enums / function names: same audit as members — role-descriptive,
  project prefix convention honored, spec tokens where the entity IS the spec's
  (message types, handshake states). ABI-visible renames are interface changes:
  one row in report §4 per rename, with consumer list, not a whisper in §3.

## Confirming evidence required
Glossary: the entry text quoted + the code entity's definition site. Members:
the spec field table line vs the struct declaration line, side by side, per
field. A verdict without the side-by-side is unfinished.

## Common false positives
- "The glossary word exists" ≠ "the glossary word applies": match concepts, not
  strings.
- Underscore tourism: adding/removing `_` to make a member "consistent" with the
  rest of the struct actively breaks spec traceability — the inconsistency with
  the project IS the fidelity to the spec; annotate it once, in the entry.
- Renaming only the definition of a struct member (consumers keep the old name
  and the build breaks — or worse: a same-named macro hides it); propagate
  tree-wide in the same transaction.
