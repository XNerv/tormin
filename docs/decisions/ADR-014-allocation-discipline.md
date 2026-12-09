# ADR-014 — Allocation discipline: wrappers + gate, not an injected allocator

Date: 2026-11-19. Status: accepted.
Context: ADR-013 moved OS, crypto and TLS ownership out of the protocol core,
but memory itself stayed half-centralized: `sources/tormin/protocol/common/util.c`
owns the buffer
family (`tm_malloc/tm_calloc/tm_buf_*`) while the parsers (consensus,
microdesc, bootstrap, policy, rend) still call `malloc/realloc/free` directly
at ~15 sites. MISRA Dir 4.12 ("no dynamic allocation") is the strict standard
alternative; for a client that parses directory documents of unbounded-but-
bounded-by-protocol size, fully static buffers would mean worst-case sizing of
the relay arrays and a memory regression for every single-circuit process. The
power-of-10 middle ground is deterministic-ENOUGH allocation: one owner,
checked growth, protocol-derived ceilings.
Decision: the core allocates through `sources/tormin/protocol/common/util.c`
only. Phase 1 (this
revision): every raw allocation site is either migrated to the `tm_buf`/
`tm_malloc` family or documented pending, `p = realloc(p, n)` self-assignment
stays structurally impossible (result into a temp, fail-closed on NULL, see
ADR-015), and a portable grep gate in `.agents/skills/c-security-audit/
scripts/audit.sh` reports raw alloc calls outside the whitelist. Phase 2 (not
now): if an embedded consumer needs its own pool, a sixth `allocator`
interface joins the public section-2 family — that would change the ABI, so
it waits for a real consumer, not a theoretical determinism argument.
Consequences: OOM behavior becomes uniform (wrapper returns NULL, caller frees
what it owns and aborts the operation — never a partial document), the memory
profile is inspectable from one file, and the audit can name the exact set of
allocation sites instead of grepping 60. The cost is a tiny indirection on
growth paths and a gate that must list common/util.c and the CLI backends as whitelist; raw
`free()` at teardown sites stays allowed (ownership, not allocation).
Links: docs/CODING_STYLE.md rule 5, docs/COMPLIANCE.md (matrix), ADR-013,
ADR-015, docs/torspec/spec/dir-spec/consensus-formats.md (document sizes).
