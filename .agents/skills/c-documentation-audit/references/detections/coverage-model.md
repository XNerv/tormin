# Detection family: coverage-model — DEPTH PER SURFACE (owner)

How much a declaration must say, by the surface it lives on. The machine
shape of this table is `doc_contract.matrix` in
`profiles/c-documentation.json`; this file is why each cell says what it
says. A cell is a floor, not a ceiling: prose beyond the tags is welcome
where the contract needs it (doc-style.md).

## api - include/tormin/tormin.h (dialect source, ordinary target)
This is where the dialect is READ FROM: its conventions define the matrix, and
where a convention and the matrix disagree the matrix is wrong (round 1 found
three such conventions: the labelled `@name` group carries the @brief of what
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
Verdict taxonomy, since two authors of one file will disagree: a
`CONTRADICTORY` row needs a claim the code disproves. A brief that is merely
vacuous (`@brief Write.` on `write`) is true, so it is a `GAP` plus the style
finding doc_check already prints - the verdict never selects the write mode;
the region the parser finds does.

## internal-header - sources/**/*.h
`@file` banner carrying the spec/ADR the module implements (the prose
already says it: sources/tormin/protocol/tor-spec/cell.h:1-2,
cert.h:1-2, channel.h:1-2 - it lacks the tags, nothing else), then the same
function/member/macro/typedef requirements as the api surface: an internal
header IS a contract, its caller just happens to live in the same product.
A macro that names a wire constant takes a one-line trailing brief (the
exemplar's `TORMIN_LOG_*`, `TORMIN_HASH_*` shape); a macro whose value is an
expression documents what it decides, not the arithmetic.

## implementation - sources/**/*.c
`@file` banner with the normative home of the module (cell.c:1-7 is already
the right prose), plus `@brief` + params + `@return` on every STATIC
function - the statics are the file's real reading surface, and nothing else
documents them. A non-static function defined here is documented at its
declaration: the matrix gives it `func_public: []` and the inventory flags
the row `decl-elsewhere`, so the contract is never written twice (twice is
where the two copies start disagreeing).
A module that carries file-scope mutable state additionally needs
`@par Invariants` in its banner: which thread writes it, what resets it, what
may read it before it is set (sources/tormin/protocol/dir-spec/dirhttp.c:18-19,
rend-spec/rend_client.c:117-123 are exactly this shape). `doc_inventory`
sets the `state` flag from a non-const file-scope definition; the tag is only
required when that flag is present.
Private struct members (a struct defined inside a .c) are exempt from the
per-member brief: the invariant block and the field names carry them, and
gating 200 private fields would buy noise, not contract. A member whose name
lies, or whose unit a reader cannot guess, still gets a trailing brief at the
author's judgement - doc_check does not demand it, doc_check demands it when
the same field appears in a header.

## test - tests/**
Banner + a one-line `@brief` per case or fixture function (decision D3): the
reader of a failing test wants to know what the case asserts, and the
assertions themselves are the code. No `@param`/`@return` demand - a test
function's signature is harness plumbing. Mocknet files are excluded (next
section, and docs/doxygen/Doxyfile:21 EXCLUDE_PATTERNS).

## tool - tools/**
Banner + a one-line `@brief` per function; a tool's whole contract is its
usage text, so `main` gets a brief and the flag parsing gets one line each.
Same D3 floor as tests.

## excluded
Any path whose `doc_contract.classes` match comes first: the mocknet support
tree (tests/support/mocknet*) - the Doxyfile already refuses it, and a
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
4. A `@brief` is satisfied inside a labelled `@name`/`@{` group
   (tormin.h:820-827); the group comment carries it, the members do not
   repeat it.
Plus the surface rule from implementation above (`func_public`, flagged
`decl-elsewhere`).

## What "covered" means for the recount
After a round, `none` and `partial` must be 0 outside the excluded class.
`exempt` rows are not gaps, but the report must say how many there are: an
audit that hides 480 exemptions in a total cannot tell a reviewer where the
real surface ended.
