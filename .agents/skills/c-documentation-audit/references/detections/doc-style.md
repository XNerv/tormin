# Detection family: doc-style — THE HOUSE DOXYGEN DIALECT (owner)

Every rule below is read off `include/tormin/tormin.h`, the only file in the
tree that carries Doxygen (the line citations are the evidence: a rule with
no line is an invention). The mechanics - wrapping, padding, the choice
between a block and a trailing comment - are owned by `apply_doc.py`; this
file owns the JUDGEMENT of what a comment must contain and how it must read.
Never restate a layout rule here as a prose instruction to a worker: if the
engine does it, the ledger must not.

## The banner (tormin.h:1-65)
`/** @file` then `@brief` with the one-line identity of the surface
(tormin.h:2-3), prose scope for the reader who opens the file first
(tormin.h:5-18), the cross-cutting conventions that every declaration in the
file inherits (tormin.h:20-35: return-value shape, timeout budget, handle
opacity, release verbs, threading, int-vs-size_t), and a `Typical use`
example in `@code`/`@endcode` (tormin.h:37-64). A module banner is shorter
but keeps the same spine: identity, what it implements (spec citation), and
what the caller must know before reading a single prototype.

## Structure inside a file (tormin.h:77-84, 86, 105, 123, 147, 196, 241, 269,
299, 357, 367-382)
`/* ==== Section N - NAME ==== */` blocks a major surface, with a paragraph
of contract prose inside the banner; `/* ---- subsection ---- */` groups the
declarations that belong together. An internal header uses the same two
levels when it has more than one kind of thing to say. Do not invent a third
level: the reader scans, and a scanner counts two.

## @brief per declaration, explicit, always (tormin.h:88, 94, 100, 107, 115)
`JAVADOC_AUTOBRIEF=YES` is set (docs/doxygen/Doxyfile:18) and the house still
writes the tag. New code never relies on it: a grep for `@brief` must find
every brief, and a first line without a tag is ambiguous with the prose
paragraphs the exemplar puts under a brief (tormin.h:150-152). A brief says
what happens, not what the identifier spells: `@brief s3.` is decoration and
`doc_check` names it.

## @param carries role, direction, NULL policy, unit (tormin.h:136, 156,
164-165, 188, 203-206, 214-216, 226-228, 248-250, 319-320, 341-344, 410, 430,
469, 492, 520-521, 555-556, 631-635)
Form: `@param name Role noun (direction; qualifier).`
Directions are the house vocabulary `(in)`, `(out)`, `(in/out)` - the same
words the internal headers already use in plain comments
(sources/tormin/protocol/tor-spec/cell.h:37-45,
sources/tormin/protocol/tor-spec/channel.h:22-24, 31-33): this is a MIGRATION
to tags, not a new convention, so the words move into the tag line and their
qualifiers stay with them (`(out: zeroed, owns no memory yet)`,
`(inout: body freed, do not reuse)`).
Add `(in; NULL is ignored)` / `(out; may be NULL)` wherever the code tests
the pointer - the NULL policy is part of the contract, and a reader who has
to open the .c to learn it is a reader who will get it wrong.
Add the unit when there is one: bytes, milliseconds, 1-based hop index,
port. `(out: 20 bytes)` (tormin.h:531) is the shape for a fixed-size
destination; a buffer whose size travels in another parameter says so
(`cap Its size (in).`, tormin.h:226).

## @return states the success and failure contract (tormin.h:110-112, 119,
152, 166-167, 180-181, 189, 206, 217, 229-232, 321-322, 329, 353-354, 364)
Every value a caller can observe, with its meaning - not "0 on success" when
the function also returns 1 (tormin.h:189, 398, 422-431). Where failure is
reported elsewhere, name the bridge: `consult tormin_last_error()`. A
function that cannot fail says so (`@return 0 always.`, tormin.h:329) - that
sentence is a contract, not a filler.

## @see links the symmetric pair (tormin.h:168, 182, 207, 238, 252, 265, 333,
346)
Bootstrap/build, connect/onion_connect, stream_close/onion_close,
resolve/resolve_reverse. If a caller must find the counterpart to release or
undo what this call did, link it here rather than describing it in prose.

## @warning is binding contract; @note is history or design
`tormin.h:291-295` (blocking, handle re-entrancy), `tormin.h:516-519`
(fail-stop entropy), `tormin.h:526-528` (SHA-1 is collision-broken),
`tormin.h:571-573` (Expand only, Extract is the caller's) - a warning tells
the embedder what will break if they ignore it. `tormin.h:142-144` (no way to
turn traces off), `tormin.h:330-332` (int for symmetry, always 0 today),
`tormin.h:722-725` (who owns the DER buffer) - a note explains why the code
is the way it is. The two are not interchangeable; a warning downgraded to a
note is a contract lost.

## @par Pipeline / @par Spec carry the citations (tormin.h:303-315, 501-512)
A multi-stage operation gets `@par Pipeline` with numbered steps, each step
citing its own passage (tormin.h:304-315); anything the spec decides for a
whole table or module gets `@par Spec` with one bullet per passage
(tormin.h:507-511). A citation may also ride inline in the brief when the
whole claim is one passage (tormin.h:639-640 x25519, 652-653 ed25519,
690-697 torsion-free and blinding, 777-779 the TLS exporter) - the rule is
that the claim and its page travel together, the two lines being one visual
unit (docs/CODING_STYLE.md:22-23 - clang-format reflows prose, not links).
Cite `docs/torspec/spec/<group>/<file>.md#anchor[:line]` and
`docs/decisions/ADR-NNN` exactly as the exemplar does; the resolution rules
belong to traceability.md.

## Vertical spacing (engine-owned)

The house leaves exactly one blank line between the previous line and a
doc block; a block is never welded to the code above it (tormin.h:92-94,
113-115). The engine enforces it (apply_doc.needs_blank) and the checker
re-measures it (doc_check: a ledger block written flush is a finding).
Flush is legal in exactly three places: file start, directly under an
opening brace, and under a preprocessor conditional (#if/#ifdef/#ifndef/
#else/#elif). A trailing /**< */ comment sits in-line and carries no rule
of its own. Blank lines are invisible to the token-identity and
code-stream gates, so this rule never fights the proof that code did not
move.

## Trailing form for a constant or a member (tormin.h:126-129, 132-133,
497-499, 801-805)
`#define X 0  /**< One-line meaning. */` and the same form for a struct
member, aligned with its neighbours. The writer picks this form only when
the requirement is a single brief (cell.h's command codes, cert.h's fields);
when the entry needs @param, @warning or several tags the block form goes
above the declaration.

## @name groups (tormin.h:820-827)
A set of declarations that belong to one idea but have no shared type gets
`/** @name Label */` + `/** @{ */` ... `/** @} */`. Inside a labelled group
the members need no @brief of their own (the group's brief covers them;
`doc_inventory` accepts that and flags the row `grouped`).

## Language (tormin.h:5-12 vs. 142-144, 291-295, 330-332, 516-519, 722-725)
Technical prose in English for what the code does; Portuguese in
`@note`/`@warning` where the sentence addresses the embedder's contract.
Follow the exemplar's split - it is the repo's existing regime, and a skill
does not invent a second one.

## What never belongs in a doc comment
A restatement of the identifier; a claim with no anchor; a TODO that the
code could carry instead; a translation of the spec's normative text (cite
it, do not paraphrase it into the header); an edit inside a spec citation
(citations are documentation - see SKILL.md doctrine 4).

## Stacked blocks bind positionally (engine-owned; pilot util.h:42-50)
A multi-declarator line (`size_t len, cap, off;`) takes one block per
member and the binding is POSITIONAL: the i-th block above the line
documents the i-th declarator. The writer splices same-position edits
right-to-left by entity position, so ledger order can never invert the
binding; `doc_check` charges a run whose stacked blocks outnumber the
declarators (a block bound to nothing is a lie). A ledger row whose text
describes member X must claim X - the entity names it, the position proves it.

## One comment per contract (doc_check: documented twice)
A block above a declaration and a `/* */` on its line must not say the
substantial same thing (word-overlap over the content words); the
contract lives in exactly one comment and the other carries only what
is complementary. When both are wanted the ledger's CONTRADICTORY row
migrates the trailing comment to the complementary wording over its own
region - never leave the copy standing.

## The @par vocabulary is closed (tormin.h:303-315, 501-512)
`@par` appears only as `@par Spec`, `@par Pipeline`, `@par Invariants`.
A `@par` carrying a prose label is a paragraph wearing a tag: make it a
plain prose line or an `@note`. A bare `Spec:`/`Pipeline:` line that
lost its `@par` is the same defect seen from the other side. The label
`Cite:` does not exist in the house - cite bare.

## The Portuguese boundary is mechanical (doc_check: Portuguese outside)
The Language split above is enforced: an accented sentence inside
`@brief`/`@param`/`@return`/`@see` segments is charged; `@note`,
`@warning`, `@par` and `@code` stay exempt, as the exemplar's split
already shows.

## A fatal contract lives in @warning
`abort()`, fail-stop, fatal: in an `@note` is charged. The exemplar
writes the fail-stop entropy contract as `@warning` (tormin.h:516-519):
a sentence that breaks the process when ignored is not a note.

## Macro doc blocks bind the whole construct (engine-owned)
A comment inside a macro's replacement list hides its line-final
backslash from the masked stream, so the engine measures the
continuation on the RAW text: the block lands above the whole `#define`
or after its last physical line, never inside the replacement list. A
multi-line trailing comment is replaced whole only when it ends the
macro; otherwise the block goes above and the prose stays.

## Two banner families only (doc_check: LINT note, not charged)
`/* ==== Section N - NAME ==== */` (eight or more `=`, title starting
`Section `) and `/* ---- sub ---- */` (four `-`). Any other family is a
house-style note, scheduled for the next content round - the direction
of travel, not a red gate for files this round did not touch.

## Archaeology is a LINT note
'removed on', 'formerly', 'round-N', 'bug hunt': the history belongs to
the commit message or the CHANGELOG; a comment keeps the current why.
Ownership words ('previously owned/returned') are contract and stay.