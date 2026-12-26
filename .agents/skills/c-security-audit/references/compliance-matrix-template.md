# Compliance matrix template (c-security-audit, Phase 5)

Copy this table into the run report (the current profile is in `docs/COMPLIANCE.md`).
One row per rule from `standards/barr-c-2018/coverage_2018.json` (Phase 2
seeds it) plus one row per confirmed finding. **Every deviation row needs
a non-empty `Justification`** — an empty deviations block reads as
compliance. Severities use the single enum `note < low < medium < high`.

| Rule | Standard / Coverage | Status | Finding / Deviation | Severity | Evidence (file / symbol) | Justification (required for every deviation) | Regression guard |
|---|---|---|---|---|---|---|---|
| e.g. CERT-INT32-C | CERT C / high | confirmed | `atoi` on untrusted input | high | `sources/.../x.c` | — (finding, no deviation) | `scripts/audit.sh` CERT-INT32-C gate; Phase 4 verifier signed off |
| e.g. BARRC-8.5.b | BARR-C:2018 / gated | deviation | intentional fail-fast `abort()` calls | low | `sources/tormin/protocol/tor-spec/crypto.c`, `sources/tormin-cli/backends/crypto/openssl.c` | "abort over silent corruption" is the accepted design; `docs/COMPLIANCE.md` lists the calls. | `scripts/audit.sh` flags as low (non-blocking) |
| e.g. 5.2.b | BARR-C:2018 / gated | deviation | `long` at parse sites | note | `sources/tormin/protocol/dir-spec/consensus.c` | Target is fixed to Windows x64/LLP64 where `long == int32_t`; a POSIX port is a separate task. | `scripts/audit.sh` flags as note (non-blocking) |

## Filling rules

- `Status`: `compliant` | `confirmed` (finding, fix pending) | `deviation`
  (accepted, justified) | `not-applicable` (justify why).
- `Evidence`: exact `file / symbol` of the code, plus the `verdict`
  (`confirmed` / `false-positive`) from Phase 4 for findings.
- `Justification`: for deviations only — what is accepted, why, and who
  approved it. "No time" and "pre-existing" are not justifications.
- `Regression guard`: compiler flag, tidy check, CI grep gate, or test
  that keeps the finding from returning. A finding without a guard is
  incomplete (SKILL.md Phase 5).
