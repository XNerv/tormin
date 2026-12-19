# Detection family: traceability — ANCHORS, OR THE SENTENCE DOES NOT GO IN
(owner)

A documented assertion is a claim about behaviour. Behaviour is read from the
code or from the spec it implements - never from the name of the function.
This file owns what counts as proof and what happens when the proof is
missing. The mechanics (resolution, rejection) live in `doc_check.resolve` /
`doc_check.resolve_row`; `apply_doc.py` calls them and refuses to write what
they cannot prove, so no unanchored sentence reaches a file.

## The anchor grammar
| Form | Meaning | Proved by |
| :--- | :--- | :--- |
| `sources/x/y.c:123` | line 123 of that file exists | file present, line within it |
| `sources/x/y.c:120-145` | the claim lives in that range | both ends exist, `hi >= lo` |
| `docs/torspec/spec/g/f.md#heading-slug` | the spec passage exists | file present + a heading whose GitHub slug matches, case-insensitive |
| `docs/torspec/spec/g/f.md:434` | a line of the vendored spec | file + line range |
| `docs/decisions/ADR-013` | the decision file exists | `docs/decisions/ADR-013*.md` |

An anchor with spaces inside it (`#tls KEY CERTAIN`, the form the exemplar
uses inside prose at tormin.h:778) resolves when read from a comment; in the
ledger's `anchors` column - a whitespace-separated list - write its canonical
slug instead (`f.md#tls-key-certain`). Never quote an anchor to sneak a space
into the column: the column is machine truth for the next round.

## The ledger rule
Every `GAP` and `CONTRADICTORY` row carries at least one anchor. An anchor is
attached to the ROW, not to each sentence: a row whose text documents three
assertions cites the three places that prove them (space-separated). The
report table prints at most three of them per group; `decisions.csv` keeps
all.

Rules of thumb for what needs which anchor:
- `@return` codes, NULL policy, buffer sizes, ownership/lifetime, blocking
  behaviour, thread affinity, side effects on the object: anchor to the
  IMPLEMENTATION line that decides it (the `return`, the `if (p == NULL)`, the
  `malloc`, the loop that waits).
- Wire formats, field order, algorithm choices, limits that come from the
  protocol: anchor to the SPEC passage (and to the implementation line where
  the spec is obeyed, when both are cheap).
- A decision that overrides or narrows the spec: anchor the ADR
  (`docs/decisions/ADR-012`, ...). The exemplar does exactly this at
  tormin.h:306 and tormin.h:372.

## An assertion without an anchor is not a gap, it is a rejection
The row is refused by the writer and named by `doc_check`. The two ways out,
and there are only two:
1. **Read the code.** Open the callee, the caller, the test that pins it, or
   the spec section the file banner cites. The anchor is one of those.
2. **The behaviour is genuinely ambiguous** (the code and its callers
   disagree, or the contract is undeclared, or a failure path contradicts the
   comment): write NOTHING for that entity, and put a line in report
   section 4 saying what is unresolved and where you looked. That is the
   documented outcome; a vague comment ("returns status", "must not be
   NULL", "see implementation") is the undocumented one dressed up as
   coverage. Never average the two into prose.

`CONTRADICTORY` is this rule's other face: the comment and the code disagree,
the code wins (it is what ships), the TEXT is corrected, and the disagreement
gets a line in section 4 with both anchors - the code's and the comment's.
Decision D4 says the same: fix the text; when the doubt is about behaviour,
file it and write nothing there.

## Spec citations are documentation, not comment filler
`docs/torspec/**` is a read-only vendoring (docs/decisions/ADR-016) and the
implemented spec is normative. Editing a citation - rewording it, "tidying"
its path, moving it to another line so the block looks even - is vandalism
(SKILL.md doctrine 4, the identical rule in c-readability-audit). If a
citation is wrong, prove it with the passage that replaces it and record the
change in section 4.

## Existing citations are the first evidence pool
`doc_inventory.py --new-round` writes `recon/cites.txt`: every citation the
in-scope tree already carries, with `file:line`. Phase 3 reads it before
opening a file: an internal header's prose banner already names its spec page
(cell.h:1, cert.h:1-2, channel.h:2, crypto.h, circuit.h:29, 38, 54-61), and
the same page anchors the migrated tags. Reusing a citation the house already
made is not laziness, it is traceability with fewer moving parts.
`recon/state.txt` lists the stateful modules; `recon/dialect.txt` is the tag
census of the exemplar.

## Degradation
An anchor that resolves mechanically is evidence. A citation to a file outside
the scope (`docs/api/**` generated output, a third-party header) is a pointer
to something this audit does not prove: use it in prose, never as the row's
only anchor. If Doxygen is unavailable the whole gate degrades - that is
`verification.md`'s business, not a reason to loosen an anchor.
