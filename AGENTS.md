# tormin

The adopted standard is BARR-C:2018 (free kit; configs enforced at the repo
root: .clang-format, .clang-tidy, .editorconfig) + CERT C security spine +
a Power of 10 subset. docs/CODING_STYLE.md states the human-readable rules
for NEW code (kit style: Allman, 80 col, g_/gp_/_t naming); docs/COMPLIANCE.md
records the accepted deviations and the pending rename pass over existing
sources.

For a C security/conformance audit of this repository, load the skill at
`.agents/skills/c-security-audit/SKILL.md` (profile:
`.agents/skills/c-security-audit/profiles/c-security.json`; recipes:
`.agents/skills/c-security-audit/references/detections/`; deterministic
pre-pass: `.agents/skills/c-security-audit/scripts/audit.sh`). Do not audit ad
hoc — follow the skill's five phases.

For a C readability/naming audit of this repository, load the skill at
`.agents/skills/c-readability-audit/SKILL.md` (profile:
`.agents/skills/c-readability-audit/profiles/c-readability.json`; recipes:
`.agents/skills/c-readability-audit/references/detections/`; deterministic
engine: `.agents/skills/c-readability-audit/scripts/`). Do not rename ad hoc —
follow the skill's five phases; the engine, not a text editor, changes
identifiers.
