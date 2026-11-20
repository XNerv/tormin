# Detection family: alloc (allocation and memory discipline)

## Purpose
Enforce the controlled-allocation policy: every heap call sits behind one project allocator seam,
allocation failure never leaks, dereferences NULL, or silently degrades behavior, and growth of
network- or disk-driven structures has a named protocol cap.

## Patterns to look for
- Raw allocator calls outside the whitelist (`*/common/util.c`, `**/backends/**`):
  `\b(malloc|calloc|realloc|free)\s*\(`
- Self-assign realloc — on failure the old block is lost (leak) and the destination is NULL:
  `=\s*realloc\s*\(\s*([A-Za-z_][\w.>-]*)\s*[,)]` where the first argument is also the assignment
  target. Real case (older snapshot, now fixed): `r->accept = realloc(r->accept, (old + np) * sizeof *prs);`
- Allocation result used unchecked: `(tm_)?(malloc|calloc)\(...\);` immediately followed by
  `memcpy`/`strcpy`/`memset` into it. Real case (older snapshot): `char *h = tm_calloc(...); memcpy(h, ...);`
- Silent line-drop on OOM inside a document parser: an `if (tmp)` after realloc whose else-path
  continues parsing. Real case, still present: `sources/tormin/protocol/dir-spec/consensus.c:299`
  and `:317` (accept/reject policy lines skipped when the grow fails) and the same shape in
  `dir-spec/microdesc.c:61/78`. Security impact: a relay's exit policy is parsed more permissively
  than the document states — fail-open.
- Growable buffers without a cap: doubling loops (`cap *= 2`) with no ceiling tied to a protocol
  maximum.

## Confirming evidence required
Quote the call site plus its failure path; show the containing function is reachable from a real
input boundary (recon map); show that no project gate (CI grep, allocator wrapper) already covers it.

## Common false positives
- Whitelisted seam files themselves (util.c, backends) — that is the allocator living, not leaking.
- Self-assign realloc already rewritten with a `tmp` check (fixed in this snapshot lineage).
- Allocations made once at init/teardown on a trusted path — report only as note, not finding.
- Test/mocknet harnesses with intentionally loose memory policy (triage per directory in phase 2).
