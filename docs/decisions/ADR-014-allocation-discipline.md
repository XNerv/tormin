# ADR-014 — Allocation discipline: wrappers + gate, not an injected allocator

Date: 2026-11-19. Status: accepted.
Context: ADR-013 moved OS, crypto and TLS ownership out of the protocol core,
but memory itself stayed half-centralized: `sources/tormin/protocol/common/util.c`
owns the buffer family (`tm_malloc/tm_calloc/tm_buf_*`) while parsers still
called `malloc/realloc/free` directly. MISRA Dir 4.12 ("no dynamic allocation")
is the strict standard alternative; for a client that parses directory
documents of unbounded-but-bounded-by-protocol size, fully static buffers would
mean worst-case sizing of the relay arrays and a memory regression for every
single-circuit process. The power-of-10 middle ground is deterministic-ENOUGH
allocation: one owner, checked growth, protocol-derived ceilings.
Decision: the core allocates through `sources/tormin/protocol/common/util.c`
only; every raw allocation site uses the `tm_buf`/`tm_malloc` family, and raw
allocation outside the whitelist is reported by the portable grep gate in
`.agents/skills/c-security-audit/scripts/audit.sh`. `p = realloc(p, n)`
self-assignment is structurally impossible (result into a temp, fail-closed on
NULL, see ADR-015). If an embedded consumer needs its own pool, a sixth
`allocator` interface can join the public section-2 family; it is not
implemented because that would change the ABI and no consumer needs it yet.
Consequences: OOM behavior becomes uniform (wrapper returns NULL, caller frees
what it owns and aborts the operation — never a partial document), the memory
profile is inspectable from one file, and the audit can name the exact set of
allocation sites instead of grepping the tree. The cost is a tiny indirection on
growth paths and a gate that must list `common/util.c` and the CLI backends as
whitelist; raw `free()` at teardown sites stays allowed (ownership, not
allocation).
Links: docs/CODING_STYLE.md rule 5, docs/COMPLIANCE.md (profile), ADR-013,
ADR-015, docs/torspec/spec/dir-spec/consensus-formats.md (document sizes).
