# Detection family: doc-style — THE DOXYGEN CONTENT DIALECT (owner)

This file owns the CONTENT rules of the dialect: what a comment must
contain and how it must read. It is project-neutral: no file, line, ADR,
spec path or tool version is cited; every rule argues for itself, and the
concrete shape of each convention comes from the project's own exemplar -
the file the audit reads the dialect from. Mechanics - wrapping, padding,
the block-versus-trailing choice - are the engine's; enforcement is the
checker's. Never restate a layout rule here as a prose instruction to a
worker: if the engine does it, the ledger must not.

| Role | Typical implementation | What it does |
| :--- | :--- | :--- |
| engine | the splice/wrapping script | lands comment text in the file, never touching the token stream |
| checker | the validation script | measures the rules and emits findings |
| inventory | the enumerator | classifies entities by doc state (none/partial/full) |
| selftest | the skill's own gate | proves the mechanics before the repo is touched |

The skill's owners table maps role to script; this document speaks only
of roles. Where a convention has a configurable surface (marker
characters, trailing style, language split), the rule below states the
INTENTION; the project's configuration and exemplar fix the concrete
value.

## The banner (content)
`/** @file` then `@brief` with the one-line identity of the surface,
prose scope for the reader who opens the file first, the cross-cutting
conventions every declaration in the file inherits (return-value shape,
timeout budget, handle opacity, release verbs, threading, int-vs-size_t),
and a `Typical use` example in `@code`/`@endcode`. A module banner is
shorter but keeps the same spine: identity, what it implements (citation
to the project's normative documentation), and what the caller must know
before reading a single prototype. The banner is the only comment a
maintainer reads before touching the file; a convention it omits will be
broken by the next person who did not see it.

## Structure inside a file (content)
Two levels, no more: a major-section banner blocks off a major surface,
with a paragraph of contract prose inside it; a sub-level marker groups
the declarations that belong together. An internal header uses the same
two levels when it has more than one kind of thing to say. Do not invent
a third level: the reader scans, and a scanner counts two. The marker
characters and titles are the project's own rendering of the two levels;
the checker measures the pair the project declares, and the rule -
exactly two levels - is the part that survives any rendering.

## @brief per declaration, explicit, always (content)
Write the tag even when the project's Doxyfile enables autobrief: a grep
for `@brief` must find every brief, and an untagged first line is
ambiguous with the prose paragraphs a block puts under its brief. A brief
says what happens, not what the identifier spells - `@brief s3.` is
decoration, and the checker names it.

## @param carries role, direction, NULL policy, unit (content)
Form: `@param name Role noun (direction; qualifier).` Directions are the
closed vocabulary `(in)`, `(out)`, `(in/out)` - when the project's
headers already use those words in untagged comments this is a MIGRATION
to tags, not a new convention, so the words move into the tag line and
their qualifiers stay with them (`(out: zeroed, owns no memory yet)`,
`(inout: body freed, do not reuse)`). Add `(in; NULL is ignored)` /
`(out; may be NULL)` wherever the code tests the pointer - the NULL
policy is part of the contract, and a reader who has to open the .c to
learn it is a reader who will get it wrong. Add the unit when there is
one: bytes, milliseconds, element counts, 1-based indices.
`@param digest Destination (out: 20 bytes).` is the shape for a
fixed-size destination; a buffer whose size travels in another parameter
says so (`@param cap Its size (in).`).

## @paramdir carries the direction on its own line (content)
`@paramdir name (direction).` states, for one parameter, only its
direction - the same closed vocabulary as the `@param` form above:
`(in)`, `(out)`, `(in/out)` (spelled `(inout)` in the short form).
Form: `@paramdir buf (out: 20 bytes).` - the qualifier rides after the
direction, exactly as in an `@param` entry. A standalone `@paramdir`
line satisfies the matrix's `@paramdir` requirement on its own; a
direction embedded in the `@param` entry satisfies it too. The
`@param` line still carries the role - `@paramdir` never replaces it,
it separates the direction from the prose so a reflow cannot detach
the one fact a caller must not miss.

## @return states the success and failure contract (content)
Every value a caller can observe, with its meaning - not \"0 on success\"
when the function also returns 1. Where failure is reported elsewhere,
name the bridge to the project's error channel (its last-error accessor,
or the out-parameter that carries the reason). A function that cannot
fail says so (`@return 0 always.`) - that sentence is a contract, not
filler.

## @see links the symmetric pair (content)
create/destroy, acquire/release, open/close, encode/decode: if a caller
must find the counterpart to release or undo what this call did, link it
here rather than describing the pairing in prose. A symmetric pair linked
once in each direction beats any paragraph that explains it.

## @warning is binding contract; @note is history or design (content)
A warning tells the embedder what will break if they ignore it: a call
that blocks or is not re-entrant, an entropy source that fails stop, a
collision-broken primitive, a function usable only as one half of a pair.
A note explains why the code is the way it is: a knob that cannot be
turned off, a type kept for symmetry, who owns a returned buffer. The
test is the reader's action: ignore it and something breaks -> warning;
read it and you stop asking why -> note. The two are not interchangeable;
a warning downgraded to a note is a contract lost.

## @par Pipeline / @par Spec carry the citations (content)
A multi-stage operation gets `@par Pipeline` with numbered steps, each
step citing the passage that decides it; anything the normative
documentation decides for a whole table or module gets `@par Spec` with
one bullet per passage. A citation may also ride inline in the brief when
the whole claim is one passage - the rule is that the claim and its page
travel together, the two lines being one visual unit: keep the citation
on the claim's line, because a formatter that reflows prose will reflow
the claim and strand the link, and the project's style guide already
says the formatter owns prose, not citations. Cite the project's
normative documents in the anchor form those documents already use -
`path#anchor[:line]` for spec-like files, decision records by their ids;
the resolution rules belong to the traceability family.

## Vertical spacing (engine)
The project leaves exactly one blank line between the previous line and a
doc block; a block is never welded to the code above it. The engine
enforces it and the checker re-measures it: a ledger block written flush
is a finding. Flush is legal in exactly three places: file start,
directly under an opening brace, and under a preprocessor conditional
(#if/#ifdef/#ifndef/#else/#elif). A trailing comment sits in-line and
carries no rule of its own. Blank lines are invisible to the
token-identity and code-stream gates, so this rule never fights the
proof that the code did not move.

Separation between documented declarations is the same rule seen from
the other side: the blank line belongs ABOVE the next block, so a wall
of prototypes whose doc blocks weld onto the previous `;` reads as
one cramped run. The checker charges a welded block on every
structural run (not only for files a ledger row touches), and the
engine's `--spacing` pass repairs it by inserting exactly one blank
line - never by rewriting prose. Two densities are the point, not
defects, and stay exempt: stacked blocks bound positionally to one
declaration line (a blank between them would only invite a miscount),
and a run of blocks over consecutive `#define`s (a constant table -
its scan density is the organization, multi-line entries included).
A weld that
is neither is worth one blank line and no more: the pass is piloted
on one file and the diff is the adjudication, because a spacing
change that reflows or regroups anything else is a wrong repair.

## Trailing form for a constant or a member (content)
`#define X 0  /**< One-line meaning. */` and the same form for a struct
member, aligned with its neighbours (`/**< Timeout, ms. */`). The
trailing form carries NO `@brief` tag: it is a gloss in an alignment
column, and a table cell does not carry markup - tags belong to the block
form. The writer picks this form only when the requirement is a single
brief (a command-code table, a struct's plain fields); when the entry
needs @param, @warning or several tags the block form goes above the
declaration. Whether the project renders trailing comments as `/**< */`
or with another marker is configurable; the intention - one gloss,
inline, tagless - is not.

## @name groups (content)
A set of declarations that belong to one idea but have no shared type
gets `/** @name Label */` + `/** @{ */` ... `/** @} */`. Inside a
labelled group the members need no @brief of their own: the group's brief
covers them, and the inventory accepts that and flags the row `grouped`.

## Language (content)
A project using this dialect has one language split: technical prose in
the machine-facing language (normally English) for what the code does;
the maintainer's own language confined to `@note`/`@warning` where the
sentence addresses the embedder's contract. Follow the project's existing
split - it is the project's regime, and the skill does not invent a
second one. The checker's mechanical exemption is wider
(@par/@code/@endcode too): that is tolerance for quoted material, not an
invitation.

## What never belongs in a doc comment (content)
A restatement of the identifier; a claim with no anchor; a TODO that the
code could carry instead; a translation of the spec's normative text
(cite it, do not paraphrase it into the header); an edit inside a spec
citation - citations are documentation, and the doctrine that they are
untouchable lives with the procedure owner.

## Stacked blocks bind positionally (engine)
A multi-declarator line (`size_t len, cap, off;`) takes one block per
member and the binding is POSITIONAL: the i-th block above the line
documents the i-th declarator. The engine splices same-position edits
right-to-left by entity position, so ledger order can never invert the
binding; the checker charges a run whose stacked blocks outnumber the
declarators - a block bound to nothing is a lie. A ledger row whose text
describes member X must claim X: the entity names it, the position proves
it.

## One comment per contract (check)
A block above a declaration and a `/* */` on its line must not say the
substantial same thing (word-overlap over the content words); the
contract lives in exactly one comment and the other carries only what is
complementary. When both are wanted the ledger's CONTRADICTORY row
migrates the trailing comment to the complementary wording over its own
region - never leave the copy standing.

## The @par vocabulary is closed (check)
`@par` appears only under the labels the project declares: the dialect
this document grew from knows exactly `Spec`, `Pipeline`, `Invariants`,
and a project may declare its own closed set but never an open one. A
`@par` carrying a prose label is a paragraph wearing a tag: make it a
plain prose line or an `@note`. A bare `Spec:`/`Pipeline:` line that lost
its `@par` is the same defect seen from the other side. A label the
project never declared does not exist - cite bare.

## The language boundary is mechanical (check)
The Language split above is enforced: a non-technical-language sentence
inside the `@brief`/`@param`/`@return`/`@see` segments is charged;
`@note`, `@warning`, `@par` and `@code` stay exempt - the embedder's
voice and quoted material live there.

## A fatal contract lives in @warning (check)
`abort()`, fail-stop, fatal: in an `@note` is charged. A sentence that
describes the process breaking when the caller ignores it is not a note;
it is the contract that keeps the embedder from learning it at runtime.

## Macro doc blocks bind the whole construct (engine)
A comment inside a macro's replacement list hides its line-final
backslash from the masked stream, so the engine measures the continuation
on the RAW text: the block lands above the whole `#define` or after its
last physical line, never inside the replacement list. A multi-line
trailing comment is replaced whole only when it ends the macro;
otherwise the block goes above and the prose stays.

## Two banner families only (check: LINT note, not charged)
The project declares exactly two banner shapes - the major-section
marker and the sub-level marker - and the checker measures that declared
pair. Any other banner family is a project-style note,
scheduled for the next content round - the direction of travel, not a red
gate for files this round did not touch.

## Archaeology is a LINT note (check)
'removed on', 'formerly', 'bug hunt': the history belongs to the commit
message or the CHANGELOG; a comment keeps the current why. Ownership
words ('previously owned/returned') are contract and stay.
