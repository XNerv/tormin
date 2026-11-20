# Compliance profile and status matrix

The normative regime for `tormin` is a hybrid subset, chosen per boundary
("all network and disk input is hostile"), not a full standard adoption:
CERT C as backbone, a MISRA C subset for types/UB/flow, a Power of 10 subset
for verifiability. Machine-readable form: `.agents/skills/c-security-audit/
profiles/c-security.json`. Re-run the deterministic gates with
`scripts/ci.ps1`; the strict compiler lane lives in `scripts/build_audit.cmd`.

## 1. Profile

| Layer | Adopted | Mechanism that enforces it |
|---|---|---|
| CERT C (backbone) | MEM*, STR*, INT* (esp. INT32-C/INT36-C), ERR33-C, FIO47-C, MSC* at the network boundary | tm_parse_num (ADR-015), clang-tidy advisory (cert-err34-c), audit script detections |
| MISRA C subset | strict integer types (<stdint.h>), no UB, explicit conversions, control-flow hygiene | compiler audit lane: /W4 /permissive- /WX (/analyze), clang -Wconversion -Wsign-conversion |
| MISRA Dir 4.12 | REPLACED by "controlled allocation" (ADR-014) | raw-alloc gate in scripts/audit.ps1 + tm_buf/tm_malloc wrappers in common/util.c |
| Power of 10 subset | bounded loops, no recursion, static/dynamic asserts at parse boundaries, coverage of parsers | CODING_STYLE + CI greps; fuzz/coverage lane planned (section 4) |

Documented deviations (stricter or looser than the letter of the standard):

| Area | Deviation | Justification |
|---|---|---|
| Control flow | no goto ANYWHERE (stricter than MISRA 15.x's conditional ban) | CODING_STYLE rule 8; CI grep fails the build |
| Function pointers | allowed only through the section-2 backend vtables | ADR-013; Po10's blanket ban would block the seam design |
| Dynamic allocation | allowed in util.c wrappers + CLI backends, ceilinged by protocol sizes | ADR-014; consensus/microdesc documents are variable-size |
| VLAs | forbidden (-Wvla in the audit lane) | stack determinism with 64 KB dir bodies on stage |

## 2. Status of the audit findings (this revision)

| # | Finding (file:line at audit time) | Rule | Disposition |
|---|---|---|---|
| F1 | atoi() on Content-Length — dir-spec/dirhttp.c, rend-spec/rend_client.c | CERT INT32-C / CWE-475 | FIXED: tm_parse_num + DIR_BODY_MAX ceiling, malformed ⇒ abort (ADR-015) |
| F2 | atoi() on CIDR bits: "/abc" silently became /0 (any) — dir-spec/policy.c | CERT INT32-C / CWE-670 | FIXED: strict digits; test_policy "/abc" case added |
| F3 | OOM during consensus/microdesc policy-line append skipped the line (fail-open) — consensus.c, microdesc.c | CERT ERR33-C / CWE-754 | FIXED: parse aborts the document (ADR-015) |
| F4 | no compiler flags at all (default /W3, no /analyze, no /WX) — scripts/build.cmd | hardening gap / CWE-1189 | FIXED: TORMIN_HARDEN lane (CMakeLists) + scripts/build_audit.cmd + /guard:cf /CETCOMPAT |
| F5 | atoi() on URL port + HTTP status in the public facade; argv knobs in the CLI | CERT INT32-C | FIXED: tm_parse_num / cli_num with fail-closed bounds |
| —  | strcpy in src/main.c (found only in the pre-restructure snapshot) | CERT STR31-C | FALSE POSITIVE here: banned by the ci.ps1 gate; verified absent |

## 3. Gate registry

| Check | Lives in | Fails build? |
|---|---|---|
| goto / banned APIs / magic literals / ADR-013 leak / format / api_proof | scripts/ci.ps1 | yes (except magic literals: report-only) |
| raw malloc/realloc/calloc outside whitelist, atoi/strtol/strtod in core, self-assign realloc, VLA | .agents/skills/c-security-audit/scripts/audit.ps1 | yes (called from ci.ps1) |
| clang-tidy (bugprone, clang-analyzer, cert-err34-c) | .clang-tidy, audit lane | no (advisory) |
| /W4 /permissive- /sdl /WX /guard:cf + CET | CMake TORMIN_HARDEN=ON | yes, in build_audit.cmd only |

## 4. Open items (planned, not yet enforced)

- Fuzzing lane (Camada 3): libFuzzer/MSVC-ASan harnesses for the 9 parse entry
  points, corpus seeded from tests/fixtures. The core's OS purity (ADR-013)
  makes these trivially portable.
- Coverage gate on protocol/ parsers (Power of 10 #9/#10).
- Allocator interface in section 2 (phase 2 of ADR-014, needs a consumer).
- Guard-state persistence and replay of known paths (ADR-010 scope note).
