# ADR-016 — Vendored torspec: the full clone is kept verbatim

Date: 2026-12-08. Status: accepted.
Context: docs/torspec/ is a read-only clone of the torspec repository
(provenance in docs/spec-map.md). It carries not only the spec books
(spec/, the only path cited by code and ADRs) but also proposals/,
attic/ and the upstream tooling (bin/, mdbook/, .gitlab-ci.yml) - 533
files and 6.0 MB the build never touches. A slimming pass (keep spec/
only) was considered on 2026-12-08 and rejected.
Decision: keep the full clone verbatim. This repository is an evidence
pack for a spec-implementation experiment: the proposal corpus behind
spec statements (e.g. dos-spec -> proposal 327, ntor-v3 -> proposal 332)
is part of the audit chain, and a partial re-clone would break internal
links inside vendored documents. The size cost (6 MB of text) is
accepted; the tree is never edited, never compiled and excluded from
the audit gates.
Consequences: refresh = re-clone over the whole directory and update the
provenance line in docs/spec-map.md; never fix upstream files in place.
Links: docs/spec-map.md (vendoring note), docs/decisions/ADR-012-onion-v3-client.md
(most proposal-heavy consumer of the corpus).
