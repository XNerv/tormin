# Detection family: traceability — ANCHORS, OR THE SENTENCE DOES NOT GO IN
(owner)

A documented assertion is a claim about behaviour. Behaviour is read from the
code or from the spec it implements - never from the name of the function.
This file owns what counts as proof and what happens when the proof is
missing. It is project-neutral: no file, line, path or tool version is
cited; every rule argues for itself, and the concrete anchor forms come
from the project's own documentation layout. The mechanics (resolution,
rejection) live in the checker's resolver; the engine calls it and refuses
to write what it cannot prove, so no unanchored sentence reaches a file.
This document speaks only of roles - the skill's owners table maps role to
script.

## The anchor grammar
| Form | Meaning | Proved by |
| :--- | :--- | :--- |
| `path/to/file.c:123` | line 123 of that file exists | file present, line within it |
| `path/to/file.c:120-145` | the claim lives in that range | both ends exist, `hi >= lo` |
| `path/to/spec.md#heading-slug` | the spec passage exists | file present + a heading whose generated slug matches, case-insensitive |
| `path/to/spec.md:434` | a line of the vendored spec | file + line range |
| a decision-record id | the decision file exists | a file matching the id under the project's decision records |

An anchor with spaces inside it (the form the project's exemplar uses
inside prose, where a reader cites a heading as they see it) resolves when
read from a comment; in the ledger's `anchors` column - a
whitespace-separated list - write its canonical slug instead
(`path/to/spec.md#some-heading-words`). Never quote an anchor to sneak a
space into the column: the column is machine truth for the next round, and
a quoted space there resolves as nothing while the comment still reads
fine - the failure is invisible until the re-audit.

## The ledger rule
Every `GAP` and `CONTRADICTORY` row carries at least one anchor. An anchor
is attached to the ROW, not to each sentence: a row whose text documents
three assertions cites the three places that prove them (space-separated).
The report table prints at most three of them per group; `decisions.csv`
keeps all. The normative-document path quoted INSIDE the comment text is
for the reader (the shape the project's exemplar uses); the `anchors`
column is machine proof - every path quoted in the text must also sit in
the column, and the column may carry more (the implementation lines).

Rules of thumb for what needs which anchor:
- `@return` codes, NULL policy, buffer sizes, ownership/lifetime, blocking
  behaviour, thread affinity, side effects on the object: anchor to the
  IMPLEMENTATION line that decides it (the `return`, the `if (p == NULL)`,
  the `malloc`, the loop that waits).
- Wire formats, field order, algorithm choices, limits that come from the
  protocol: anchor to the SPEC passage (and to the implementation line
  where the spec is obeyed, when both are cheap).
- A decision that overrides or narrows the spec: anchor the decision
  record that made it (the project's ADRs / decision records). A narrowing
  not traceable to the record that authorized it reads as a bug, and the
  reader cannot check it without the id.

## An assertion without an anchor is not a gap, it is a rejection
The row is refused by the engine and named by the checker. The two ways
out, and there are only two:
1. **Read the code.** Open the callee, the caller, the test that pins it,
   or the spec section the file banner cites. The anchor is one of those.
2. **The behaviour is genuinely ambiguous** (the code and its callers
   disagree, or the contract is undeclared, or a failure path contradicts
   the comment): write NOTHING for that entity, and put a line in report
   section 4 saying what is unresolved and where you looked. That is the
   documented outcome; a vague comment - returns status, must not be NULL,
   see implementation - is the undocumented one dressed up as coverage.
   Never average the two into prose.

`CONTRADICTORY` is this rule's other face: the comment and the code
disagree, the code wins (it is what ships), the TEXT is corrected, and the
disagreement gets a line in section 4 with both anchors - the code's and
the comment's. The skill's decision log says the same: fix the text; when
the doubt is about behaviour, file it and write nothing there.

## Spec citations are documentation, not comment filler
The project's normative documentation tree is vendored read-only, per the
project's decision records, and the implemented spec is normative. Editing
a citation - rewording it, tidying its path, moving it to another line so
the block looks even - is vandalism (the skill's doctrine; the identical
rule in the sister skill). If a citation is wrong, prove it with the
passage that replaces it and record the change in section 4.

## Existing citations are the first evidence pool
The inventory writes `recon/cites.txt` at round open: every citation the
in-scope tree already carries, with `file:line`. Phase 3 reads it before
opening a file: an internal header's prose banner already names its spec
page (the project's internal headers often carry their normative page in
the `@file` banner), and the same page anchors the migrated tags. Reusing
a citation the repo already made is not laziness, it is traceability with
fewer moving parts. `recon/state.txt` lists the stateful modules;
`recon/dialect.txt` is the tag census of the project's exemplar.

## Degradation
An anchor that resolves mechanically is evidence. A citation to a file
outside the scope (generated API output, a third-party header) is a
pointer to something this audit does not prove: use it in prose, never as
the row's only anchor. If Doxygen is unavailable the whole gate degrades -
that is `verification.md`'s business, not a reason to loosen an anchor.
