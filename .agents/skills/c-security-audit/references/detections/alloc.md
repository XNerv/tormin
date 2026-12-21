# Detection family: alloc (allocation and memory discipline)

## Purpose
Enforce the controlled-allocation policy: every heap call sits behind one project allocator seam,
allocation failure never leaks, dereferences NULL, or silently degrades behavior, and growth of
network- or disk-driven structures has a named protocol cap.

## Patterns to look for
- Raw allocator calls outside the whitelist (`*/common/util.c`, `**/backends/**`):
  `\b(malloc|calloc|realloc)\s*\(` — `free()` is excluded (teardown ownership, ADR-014).
- Self-assign realloc — on failure the old block is lost (leak) and the destination is NULL:
  `=\s*realloc\s*\(\s*([A-Za-z_][\w.>-]*)\s*[,)]` where the first argument is also the assignment
  target. Real case (older snapshot, now fixed): `r->accept = realloc(r->accept, (old + np) * sizeof *prs);`
- Allocation result used unchecked: `(tm_)?(malloc|calloc)\(...\);` immediately followed by
  `memcpy`/`strcpy`/`memset` into it. Real case (older snapshot): `char *h = tm_calloc(...); memcpy(h, ...);`
- Silent line-drop on OOM inside a document parser: an `if (tmp)` after realloc whose else-path
  continues parsing. Snapshot pin: HEAD `54d19ebafb27055d6d803b54b0f300c873ab1608` (2026-12-20).
  Verified at that pin: the old `consensus.c:299`/`:317` and `microdesc.c:61`/`:78` citations
  were stale. The current shape is the opposite of line-drop:
  `consensus.c:441-448` and `:471-478` and `microdesc.c:74-83` / `:102-111` grow into a temp
  (`tm_realloc`), `if (!tmp)` frees the scratch buffer and `return -1` — the whole document
  fails closed (the inline comment names the fail-open hazard being avoided). Do not
  re-report these as line-drop; a regression would be an `if (tmp) { use }` fall-through that
  continues parsing instead of returning. Unchecked-alloc use still exists as a distinct
  pattern (e.g. `tm_malloc` then immediate `memcpy`, CERT-MEM35-C — `scripts/audit.sh` flags
  `microdesc.c:169` and `:327` at this pin; confirm reachability in Phase 4).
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
