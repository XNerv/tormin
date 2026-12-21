# BARR-C:2018 Enforcement Kit

Machine-enforceable configuration for Barr Group's Embedded C Coding
Standard, BARR-C:2018 (https://barrgroup.com/embedded-c-coding-standard).

Upstream, drop these files into your repository root. **In this repository they
were promoted to the root on 2026-11-20 and deleted from this directory** (see
`PROVENANCE.md`); only the files still present here remain vendored:

| File | Purpose | Here? |
|---|---|
| `.clang-format` | The formatter config for the standard's white-space, brace, and line rules (clang-format 16+). Validated against the book's own examples. | **Promoted to repo root 2026-11-20** |
| `.editorconfig` | Editor-level line endings, indentation, and charset. | **Promoted to repo root 2026-11-20** |
| `.clang-tidy` | Static-analysis mapping of the decidable correctness rules (clang-tidy 17+). | **Promoted to repo root 2026-11-20** (advisory `.clang-tidy.housestyle` still vendored here) |
| `COMPILER_FLAGS.md` | The compiler warning gates for rules tools cannot express. | Vendored here |
| `check.sh` | One-command local/CI conformance check. | Vendored here |
| `ci/github-actions.yml` | Ready-made CI job. | **Adapted into `.github/workflows/barr-c-2018.yml` 2026-11-20** |
| `AGENTS_BARRC.md` | Context file for AI code generators; commit at repo root. | Vendored here (root copy is the project's AGENTS.md guidance) |
| `CODE_GENERATION_POLICY.md` | The 2026 edition's generated-code rules as adoptable policy. |
| `errata_2018.html` | Errata for the printed 2018 edition. |
| `COVERAGE_2018.md` | Per-rule map of all 167 rules to their enforcement mechanisms (or code review). |
| `coverage_2018.json` | The same coverage map, machine-readable. |

Known limits, stated plainly: Rule 8.3.a (break aligned with its case label)
is outside clang-format's expressive range; volatile discipline, ISR rules,
and cast commentary are review-and-flags territory (see COMPILER_FLAGS.md).

(c) 2026 Barr Group. These configuration files may be freely copied into
any project that adopts the BARR-C coding standard.
