# tormin

The adopted standard is BARR-C:2018 (free kit; configs enforced at the repo
root: .clang-format, .clang-tidy, .editorconfig) + CERT C security spine +
a Power of 10 subset. docs/CODING_STYLE.md states the human-readable rules
for NEW code (kit style: Allman, 80 col, g_/gp_/_t naming); docs/COMPLIANCE.md
tracks the pending rename pass over existing sources (the reformat pass
landed 2026-12-06).

For a C security/conformance audit of this repository, load the skill at
`.agents/skills/c-security-audit/SKILL.md` (profile: `profiles/c-security.json`;
recipes: `references/detections/`; deterministic pre-pass: `scripts/audit.sh`).
Do not audit ad hoc — follow the skill's five phases.

For a C readability/naming audit of this repository, load the skill at
`.agents/skills/c-readability-audit/SKILL.md` (profile:
`profiles/c-readability.json`; recipes: `references/detections/`;
deterministic engine: `scripts/`). Do not rename ad hoc — follow the
skill's five phases; the engine, not a text editor, changes identifiers.
