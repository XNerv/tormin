# Detection family: coverage-model — DEPTH PER SURFACE (owner)

How much a declaration must say, by the surface it lives on. The machine
shape of this table is `doc_contract.matrix` in the profile; this file is
why each cell says what it says. It is project-neutral: every rule argues
for itself, and the project's paths, counts and dates live in the profile
and the round directory, not here. A cell is a floor, not a ceiling: prose
beyond the tags is welcome where the contract needs it (doc-style.md).

## api - the project's exemplar header (dialect source, ordinary target)
This is where the dialect is READ FROM: its conventions define the matrix, and
where a convention and the matrix disagree the matrix is wrong (three
conventions earned it the hard way: the labelled `@name` group carries the @brief of what
it encloses, a callback member inherits the enclosing table's @return, and a
void callback owes none - each one was added to the engine, not to the file).
Its individual lines carry no exemption: `@param sock` on a member whose
parameter is `ctx` is a CONTRADICTORY row like any other, a non-void callback
with no `@return` is a GAP, and `@brief Write.` on `write` is a finding. The
surface is public, so authoring there is double-blind (two passes, worksheet)
and every written line is listed in report section 4 - the bar is a stricter
PROOF, never a lighter one.
Required: file banner (`@file` + `@brief`); every function `@brief` +
`@param` for each parameter with its direction + `@return` when non-void;
typedefs, macros, members and globals one `@brief`; a function-pointer member
the full callback contract (`member_fnptr`) unless the enclosing table already
states the `@return` for all of them.
`@see` is convention (doc-style.md), never a matrix requirement: it never
appears in a row's `missing`.
Verdict taxonomy, since two authors of one file will disagree: a
`CONTRADICTORY` row needs a claim the code disproves. A brief that is merely
vacuous (`@brief Write.` on `write`) is true, so it is a `GAP` plus the style
finding the checker already prints - the verdict never selects the write mode;
the region the parser finds does.

## internal-header - the project's internal headers (the profile names the globs)
`@file` banner carrying the normative document or decision record the module
implements - a module whose banner cites nothing leaves the reader no way to
check the code against the source of its rules, and un-cited conformance
prose drifts from the norm first and loudest - then the same
function/member/macro/typedef requirements as the api surface: an internal
header IS a contract, its caller just happens to live in the same product.
A macro that names a wire constant takes a one-line trailing brief (the
project's exemplar's constant table is this shape); a macro whose value is an
expression documents what it decides, not the arithmetic.

## implementation - the project's .c files
`@file` banner with the normative home of the module - the banner citation is
the only place that names where the module's rules are decided, and a banner
without it makes every reader rediscover the authority from the code -
plus `@brief` + params + `@return` on every STATIC
function - the statics are the file's real reading surface, and nothing else
documents them. A non-static function defined here is documented at its
declaration: the matrix gives it `func_public: []` and the inventory flags
the row `decl-elsewhere`, so the contract is never written twice (twice is
where the two copies start disagreeing).
A module that carries file-scope mutable state additionally needs
`@par Invariants` in its banner: which thread writes it, what resets it, what
may read it before it is set; undeclared, those three answers surface as a
corruption, not as a contract. The inventory
sets the `state` flag from a non-const file-scope definition; the tag is only
required when that flag is present.
Private struct members (a struct defined inside a .c) are exempt from the
per-member brief: the invariant block and the field names carry them, and
gating hundreds of private fields would buy noise, not contract. A member whose name
lies, or whose unit a reader cannot guess, still gets a trailing brief at the
author's judgement - the checker does not demand it in the `.c`; the same
field in a header IS demanded, by that header's row.

## test - the project's tests
Banner + a one-line `@brief` per case or fixture function: the
reader of a failing test wants to know what the case asserts, and the
assertions themselves are the code. No `@param`/`@return` demand - a test
function's signature is harness plumbing. Mock-harness files are excluded
(next section, and the project's Doxyfile `EXCLUDE_PATTERNS` already refuses
them).

## tool - the project's tools
Banner + a one-line `@brief` per function; a tool's whole contract is its
usage text, so `main` gets a brief and the flag parsing gets one line each.
Same floor as tests.

## excluded
Any path whose `doc_contract.classes` match comes first: the mock-harness
support tree (the profile's exclude pattern names it) - the project's
Doxyfile already refuses it, and a
generated or test-harness fixture is not documentation surface. Excluded rows
stay in the inventory with state `excluded` so the recount can prove that
everything NOT excluded reached `full`.

## The four narrowing rules the scripts apply (the matrix lists tags; these
decide which of them a given entity actually owes)
1. `@return` is not owed by a function whose return type is void.
2. `@param`/`@paramdir` are not owed by an entity with no parameters -
   including `(void)` and a function-pointer member declared `(*f)(void)`.
3. `@par Invariants` is owed only by a module carrying file-scope mutable
   state.
4. A `@brief` is satisfied inside a labelled `@name`/`@{` group: the label
   is the brief for the set, and repeating it per member only hands authors
   near-identical lines to drift apart; the group comment carries it, the
   members do not repeat it.
5. A prototype whose definition in the same file is fully documented is
   folded onto it: the contract lives at the definition (the engine
   reports ALREADY for such rows), and the proto occurrence is not a
   separate gap. An undocumented definition leaves the prototype as the
   only place the contract can live, so it stays a gap.
6. Stacked declarators bind above-blocks positionally, one block per
   declarator in source order, skipping declarators that already carry
   a trailing gloss; a trailing gloss belongs to the declarator that
   precedes it, even when it sits on the next declarator's line. The
   inventory distributes comments this way and the engine must never
   insert an above-block mid-declaration (trailing form, or refuse).
Plus the surface rule from implementation above (`func_public`, flagged
`decl-elsewhere`).

## What "covered" means for the recount
After a round, `none` and `partial` must be 0 outside the excluded class.
`exempt` rows are not gaps, but the report must say how many there are: an
audit that hides the exemptions in a total cannot tell a reviewer where the
real surface ended.
