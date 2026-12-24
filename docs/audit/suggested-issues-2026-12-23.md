# Suggested issues and maintainer decisions — 2026-12-23

These are follow-ups only. No third-party file was edited.

1. **D-01 — Validate selector failures (warning).** `md_new`, `aes_new`, and
   `rsa_verify` document named selectors, while the OpenSSL backend treats every
   unnamed value as a fallback algorithm. Decide whether to reject invalid values
   or to make the fallback explicit in the public contract. Proposed fixes are
   either input validation in the backends or exact fallback documentation.
2. **D-02 — Document the Ed25519 blinding precondition (warning).** The reference
   backend requires an already-clamped 32-byte little-endian scalar. Decide whether
   the public callback should require that precondition or perform the clamp itself.
3. **D-03 — Review remaining diagnostic text (needs review).** Decide whether to
   change the `edprobe.c` signing payload `"oi"` to `"hi"`; it changes the diagnostic
   signature output. Also review the Portuguese usage error in `gen_headers.pl`
   before translating it because CLI consumers may match it.
4. **D-04 — Historical language items (frozen/deferred).** The archived development
   journal is explicitly preserved verbatim. Historical commit messages also remain
   in Portuguese; do not rewrite history without a maintainer decision.
5. **D-05 — Run the real Doxygen gate (degraded evidence).** `doxygen` is unavailable
   in this environment. Run it with `docs/doxygen/Doxyfile`, exclude third-party
   paths, and capture before/after warnings. Decide whether to expand `FILE_PATTERNS`
   beyond `*.h *.md` so implementation and test/tool surfaces are checked.
6. **D-06 — Resolve recorded functional documentation debt (warning).** The open
   items in `docs/COMPLIANCE.md` include unchecked `tm_buf_put` results, modulo bias,
   the `n_sub_ok` stub, and the unused `deadline` in `tormin_build_circuit`. They were
   not changed in this documentation-only pass.
7. **D-07 — Upstream specification link issue (issue only).** The official
   `negotiating-channels` page links to `preliminaries.html#random-values`, but the
   official preliminaries page has no such heading. First-party citations were moved
   to the valid `#ciphers` section. Suggest an upstream documentation issue; do not
   edit the vendored clone in this repository.
8. **D-08 — Refresh line-number citations (maintenance).** Fixed citations were
   updated to the current tree, but any future code edit can stale them again.
   Consider symbol anchors or a CI check for `file / symbol` citations.
