---
name: c-security-audit
description: Audit C code against CERT C (security spine) + BARR-C:2018 kit (style spine) + Power of 10; emit findings JSON and a compliance matrix.
whenToUse: When auditing a C project for memory safety, determinism, or validation.
---

# C security conformance audit

Standards spine (all free): CERT C (security) + BARR-C:2018 (style/correctness;
the vendored coverage map and lexical reference check live in
`standards/barr-c-2018/` — the enforcement configs themselves were promoted to
the repository root on 2026-11-20 and deleted from there, see `PROVENANCE.md`)
+ Power of 10. Official MISRA text is paywalled — never audit against it; BARR-C covers
the same territory. Phase 2 must load `standards/barr-c-2018/coverage_2018.json` and
seed one matrix row per rule from it (values: `gated` / `advisory` / `gap` / `review`).

Adopted baseline (2026-11-21; verified against HEAD `54d19ebafb27055d6d803b54b0f300c873ab1608`): the kit's config files live at the repository root
(`.clang-format`, `.clang-tidy`, `.editorconfig` — Allman/80/LF format; `g_`/`gp_`/`_t`
naming hard-gated) and `docs/CODING_STYLE.md` states the rules for new code. The old
"house style wins" formatting deviations are retired; the tree still carries pre-adoption
format and `tm_`-style globals — closing that gap (reformat pass, globals/typedef renames
at the public seams) is this skill's phase-5 work when run, not config drift to re-report.

Profile source of truth: `profiles/c-security.json` (6 detection families with rules,
regexes and severities; one severity enum — `note < low < medium < high`, only
high/medium block — see `severity_enum` there). Concrete recipes with real examples:
`references/detections/*.md`. Deterministic agentless pre-pass: `scripts/audit.sh`
(POSIX sh — under Git Bash on Windows; the only *audit* script, no PowerShell variant;
`standards/barr-c-2018/check.sh` is the vendored upstream kit reference, not a
second audit engine) — one JSON finding per line; run this first: it is free and
never hallucinates. It is a **partial pre-pass**, not the whole profile: it covers
the rules listed in its header (alloc / ints-parse / ub-flow / barr-c families;
`--family` selects one). Rules with no script gate (e.g. CERT-INT36-C, CERT-MSC32-C,
Po10-bounded-loops, sanitizer/fuzz lanes) need Phase 3/4 manual or compiler work —
absence of a script finding is not proof of absence.

## Output contract (every run ends with both)

1. Findings JSON: `{file, line, rule, cwe, severity, evidence, verdict}` —
   the pre-pass (`scripts/audit.sh`) emits `verdict: "pending"` and `line: 0`
   for file-level findings; Phase 3/4 then sets `confirmed` or `false-positive`.
   Severities use the single enum `note < low < medium < high` (exit 1 only on
   high/medium; `low` is advisory-but-tracked, `note` is non-blocking).
2. A compliance matrix (proposed at `docs/COMPLIANCE.md`): rule -> status ->
   finding/deviation, with an explicit justification column per deviation
   (MISRA-style). Use the template in `references/compliance-matrix-template.md`
   (it has the justification, evidence and severity columns; every deviation
   row needs a non-empty justification). Never ship a matrix with an empty
   deviations block — silence reads as compliance.

## Phase 1 — Recon (read-only)

Inventory before judging: build system and the compiler flags actually in
effect (not the ones docs claim), language standard, third-party dependencies
and who owns memory/crypto, and the trust-boundary map — every entry point that
reads network, disk, IPC, or argv. A parser of a signed document is still
untrusted input. Record which static gates already exist (CI greps, formatters,
API bans); later phases must not re-report what a gate enforces.

## Phase 2 — Ruleset (adapt the profile)

Load `profiles/c-security.json`, then adapt: disable families or regions an
existing project gate already enforces; set the allocator whitelist to the
project's actual allocation seam; turn documented deviations into matrix rows
instead of findings. Keep the adapted profile diff next to the report — every
profile edit must stay traceable to why.

## Phase 3 — Fan-out (one auditor per detection family)

If a parallel delegation tool is available, spawn one auditor per detection
family concurrently, each restricted to that family's recipe file and returning
findings in the output-contract schema; otherwise iterate the families
sequentially in your own context. Auditors are read-only: they quote the exact
line as evidence and never propose fixes — fixes come only in phase 5, so a
finding can never be "fixed" before it was confirmed.

## Phase 4 — Adversarial verification (one per finding)

For every finding, an independent verifier is instructed to REFUTE it: read the
surrounding function, check whether a project gate or an earlier fix already
covers it, check reachability from a real trust boundary, and only then keep
it. Mark refuted items `false-positive` with the reason — they belong in the
report; suppressing them silently is how audits lose trust.

## Phase 5 — Matrix + fixes

Merge confirmed findings into the compliance matrix. For each one, add the
minimal fix and a regression guard (compiler flag, tidy check, CI grep gate, or
unit/fuzz test) — a finding without a gate is a finding that comes back. Order
fixes by trust boundary, not by file order.

## Myths to avoid

- clang-tidy's `cert-*` group is mostly C++; for C the value is in
  `bugprone-*`, `clang-analyzer-*` and the few real C checks such as
  `cert-err34-c` (atoi-class catches).
- There is no `cppcheck --addon=cert`; its open-source addon maps a subset of MISRA rule
  ids — and MISRA is paywalled, so buy nothing: BARR-C:2018 (vendored kit) is this
  profile's style/correctness spine.
- "Zero dynamic allocation" (a literal reading of MISRA Dir 4.12 — a text we neither
  ship nor chase) is usually the wrong policy where large or variable-size documents
  are parsed; adopt the controlled-allocation policy instead (single allocator seam,
  caps named at protocol limits, no self-assign `realloc`, fail-closed on allocation
  failure). The profile encodes this in `dir4.12_policy`.
- A grep of patterns is partial recall, not proof: it finds syntax, not
  semantics. Confirmed absence needs warning-as-error lanes, sanitizers and
  fuzzing of every parsing entry point — recommend them even when out of
  scope for the run.
- **Authoritative flow rule (one rule, all surfaces):** `goto` is advisory only
  (BARR-C 1.7.c, `note`, never blocks — `scripts/audit.sh` check 4 and the kit's
  `check.sh` agree). `exit`/`abort`/`setjmp`/`longjmp` (BARR-C 8.5.b) are flagged
  as `low` (non-blocking); the only documented exception is the CLI `main()` seam
  (`// barr-c:allow`, PROVENANCE.md). `AGENTS_BARRC.md`'s "No goto/continue"
  line is the same advisory, not a hard gate. Function-pointer bans are opinions,
  not safety requirements; audit against this profile, not folklore.

## Harness adapters

Orchestration verbs above are capability statements. Mapping to mechanisms:

- Parallel auditor fan-out — DSH: `subagent`/`workflow`; Claude Code: Task
  tool + `.claude/agents`; AGENTS.md-only harnesses: sequential in-context
  loop; plain CI: `scripts/audit.sh --family <alloc|ints-parse|ub-flow|barr-c>`
  (once per script-covered family; families without a script gate — crypto-api,
  spec-traceability, toolchain-hardening — are manual/compiler checks).
- Steering a running auditor — DSH: `send_message`/`list_agents`; Claude Code:
  continue the child; elsewhere: not available.
- Loading this skill — DSH scans the `.agents/skills` roots; Claude Code uses
  the same SKILL.md format under `.claude/skills`; other harnesses: point
  here from `AGENTS.md`.
- Deterministic pre-pass — any harness or bare CI: run the audit script; its
  JSON feeds phase 3 directly, and agent findings must add to it, never
  contradict it without phase-4 evidence.