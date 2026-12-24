# Compliance profile and status matrix

The normative regime for `tormin` is a hybrid subset, chosen per boundary
("all network and disk input is hostile"), not a full standard adoption:
CERT C as the security spine, **BARR-C:2018** as the style/correctness spine
(free enforcement kit vendored at `.agents/skills/c-security-audit/standards/
barr-c-2018/`, provenance in its PROVENANCE.md), and a Power of 10 subset for
verifiability. Official MISRA is paywalled and deliberately NOT audited
against. Machine-readable form: `.agents/skills/c-security-audit/profiles/
c-security.json` (with `coverage_map` into the BARR kit's 167-rule table).
Re-run the deterministic gates with `scripts/ci.ps1`; the strict compiler lane
lives in `scripts/build_audit.cmd`.

## 1. Profile

| Layer | Adopted | Mechanism that enforces it |
|---|---|---|
| CERT C (security spine) | MEM*, STR*, INT* (esp. INT32-C/INT36-C), ERR33-C, FIO47-C, MSC* at the network boundary | tm_parse_num (ADR-015), audit.sh check 1 (atoi/atol/atof/strtod, blocking) |
| BARR-C:2018 (style/correctness spine) | adopted in full at the repo root 2026-11-21 (kit `.clang-format`/`.clang-tidy`/`.editorconfig`, `WarningsAsErrors: '*'`); lexical gates (3.5/3.6/4.1/5.2/1.7/8.5 families) deterministic in `scripts/audit.sh` with comment/literal stripping better than upstream check.sh (plus a raw-byte CR detector for the Windows CRLF blind spot) | root configs (format + naming, hard), `.agents/skills/c-security-audit/scripts/audit.sh` blocks 6–8, `.clang-tidy.housestyle` on the advisory audit lane |
| MISRA C | NOT adopted (paywalled); the historical MISRA subset items live on as BARR-C/HARDEN/CONTROLLED-ALLOC ids in the profile | — |
| Power of 10 subset | bounded loops, no recursion, static/dynamic asserts at parse boundaries, coverage of parsers | CODING_STYLE + CI greps; fuzz/coverage lane planned (section 4) |

Documented deviations (stricter or looser than the letter of the standard):

| Area | Deviation | Justification |
|---|---|---|
| Control flow | no goto ANYWHERE (stricter than MISRA 15.x's conditional ban) | CODING_STYLE rule 8; CI grep fails the build |
| Function pointers | allowed only through the section-2 backend vtables | ADR-013; Po10's blanket ban would block the seam design |
| Dynamic allocation | allowed in util.c wrappers + CLI backends, ceilinged by protocol sizes | ADR-014; consensus/microdesc documents are variable-size |
| VLAs | forbidden (-Wvla in the audit lane) | stack determinism with 64 KB dir bodies on stage |
| BARRC-5.2.b (short/long) | `long` kept at parse sites (consensus.c/252, util.c, policy.c et al.) | target fixed to Windows x64/LLP64 where long==int32_t; portability rewrite is a POSIX-port task, audit emits notes only |
| BARRC-8.5.b (abort) | two intentional fail-fast abort() calls (crypto.c, backends/crypto/openssl.c) | "abort over silent corruption" is the documented design; severity low, matrix-listed |
| BARR-C formatting family | DONE 2026-12-06: the kit's Allman/80-col format was adopted at the repository root (2026-11-21) and the mechanical format pass now runs over sources/ and include/ (token-identical: 60 files, 0 non-whitespace changes, verified against HEAD; ctest 15/15 after). The remaining style finding is the naming family only | rename pass (`g_`/`gp_`/`_t` vs `tm_`), phase-5 item, still open |

## 2. Status of the audit findings (this revision)

> **Re-baselined 2026-12-06.** The kit standard adopted at the repo root
> (2026-11-21) is now enforced against the sources: the format pass landed
> (Allman/80-col, mechanical, token-identical, CI-gated) and the CRLF file
> found in the re-baseline (dir-spec/fallback_dirs.c) is fixed - the 3.6.a
> control-character gate is silent. The one open finding family is naming
> (`g_`/`gp_`/`_t` vs the existing `tm_` prefix), tracked below as the
> phase-5 rename pass.

| # | Finding (file / symbol at audit time) | Rule | Disposition |
|---|---|---|---|
| F1 | atoi() on Content-Length — dir-spec/dirhttp.c, rend-spec/rend_client.c | CERT INT32-C / CWE-475 | FIXED: tm_parse_num + DIR_BODY_MAX ceiling, malformed ⇒ abort (ADR-015) |
| F2 | atoi() on CIDR bits: "/abc" silently became /0 (any) — dir-spec/policy.c | CERT INT32-C / CWE-670 | FIXED: strict digits; test_policy "/abc" case added |
| F3 | OOM during consensus/microdesc policy-line append skipped the line (fail-open) — consensus.c, microdesc.c | CERT ERR33-C / CWE-754 | FIXED: parse aborts the document (ADR-015) |
| F4 | no compiler flags at all (default /W3, no /analyze, no /WX) — scripts/build.cmd | hardening gap / CWE-1189 | FIXED: TORMIN_HARDEN lane (CMakeLists) + scripts/build_audit.cmd + /guard:cf /CETCOMPAT |
| F5 | atoi() on URL port + HTTP status in the public facade; argv knobs in the CLI | CERT INT32-C | FIXED: tm_parse_num / cli_num with fail-closed bounds |
| F6 | NETINFO other_addr octets emitted reversed on the client path (channel.c shift-wrote an in_addr-style value) | ADR-001 / negotiating-channels.md#NETINFO-cells (SHOULD: actual peer address) | FIXED 2026-12-09: pure tm_netinfo_body() builder, textual wire order; byte-exact regression test in test_channel (the guard ADR-001 promised) |
| F7 | consensus/keys quorum was ceil(n/2) = exactly HALF of the authorities | dir-spec/computing-consensus.md ("majority = more than half"), ADR-005/010 trust bar | FIXED: n/2 + 1 gates in bootstrap.c/authcerts.c; signature gate ok*2 > known |
| F8 | exit-policy bogon table held mislabeled 192.2.0.0 and 198.18.0.0/24 instead of TEST-NET-1/2 | item:p:public-ipv4 (RFC5737) | FIXED: 192.0.2.0/24 + 198.51.100.0/24; probes in test_policy |
| F9 | exit eligibility skipped the port check when the md carried no p-line (saw_any short-circuit = fail-open); --build-only (want_port 0) starved selection | ADR-011 "eligible ONLY if the summary lists P"; ADR-015 fail-closed spirit | FIXED: unconditional engine check; inert with no wanted port; ADR-011 learn-path scenario added to it_mocknet (live verified) |
| F10 | four protocol sites read time(NULL) directly, bypassing the registered clock interface | ADR-013 (OS-free core; deterministic testability) | FIXED: tm_now_sec() seam in bootstrap.c/cert.c/channel.c; _mkgmtime/timegm ifdef replaced by pure-C99 tm_timegm |
| F11 | CLI --fetch/--resolve left rc=1 on the success path (exit 1 even with a printed page) | product bug (RUNNING-PROOF open issue) | FIXED 2026-12-09: rc=0 on success; live-verified (checkip page printed, exit 0) |
| F12 | tormin_http_get scanned only LF LF for the header/body cut - whole CRLF-terminated HTTP responses were dropped | HTTP is CRLF-terminated (dir-spec/standards-compliance.md; RFC 9112 2.2) | FIXED 2026-12-09: CRLF CRLF with LF LF tolerance in facade and CLI onion path; live-verified |
| F13 | onion services only reachable through the library API, not the CLI | product surface gap (ADR-012 machinery existed) | CLOSED 2026-12-09: --fetch http://<name>.onion/ drives tormin_onion_open/connect end to end (public API only, CODING_STYLE rule 11) |
| F14 | dead code audit (transitive reachability from the facade/CLI/tests): 16 unreachable functions, the write-only is_exitsit cluster, the Phase-A DirPort fetcher, 3 unused struct fields, 4 orphan defines, duplicated TOR_/TM_ constants; plus simplification: line/b64/PEM/link-spec/HTYPE-idiom unification and the consensus/hsdirs/socks/microdesc/build decompositions (~350 net lines out of protocol/, worst nesting 8->5) | BARR-C 2.x (unused), Po10 #4/#6 (function size, gate unenforced), ADR-012 (Phase-A), ADR-017 (naming) | FIXED 2026-12-11; test_rend/test_onion scenarios retargeted; Phase-A pump lives as test-local code; accepted-complexity list below |
| F15 | tm_buf_put return values ignored in the WHERE-HSDESC/KEYBLIND scratch accumulators: an allocation failure would hash a SHORT buffer and silently yield wrong ring indices (pre-existing pattern, pre-extraction too) | CERT MEM38-C-adjacent / ADR-014 fail-closed intent | OPEN (2026-12-11, surfaced by the extraction review): fix = check tm_buf_put inside the scratch accumulators in rend.c, including the index helpers and blinding/credential paths, and break to TM_HS_ERR; small, needs one KAT re-run |
| F16 | clarity audit (params pass): single-letter ambiguous parameters tree-wide renamed to the vocabulary in docs/GLOSSARY.md; parameter/return contracts added at every declaration (headers authoritative, DRY); found and fixed while documenting: tm_authkeys_parse accepted a certificate truncated before dir-key-certification (fail-open, now -1 + negative test), tormin_resolve inverted tm_ip4_format's char-count convention and ALWAYS failed (now exit-0 live), tm_certs_cell_build swallowed OOM (now -1), oc_send evaluated tm_circuit_nops before its NULL guard (reordered), socks ATYP-3 domain length unbounded (range-checked like F0/F1), tm_authkey_validate was a declaration with no definition (removed). Reported, still open: modulo bias in pick_rp/pick_weighted draws, pathsel n_sub_ok empty stub (cross-role /16 rule), tormin_build_circuit (void)deadline | CERT MSC/C90-adjacent naming + family of the above rules | FIXED 2026-12-11 (renames/docs + the six hard fixes); opens listed for the next audit run |

## 4b. Accepted complexity (named exceptions, 2026-12-11 review)

Channel and circuit state machines mirror the negotiating-channels
state-for-state; descriptor line parsers keep source-order arms so each
carries its spec citation (a dispatch table would break traceability);
the onion attempt-instrumentation table is deliberate diagnostics for
lt_onion; ntor v2/v3 dual stack is vector-mandated; the mocknet's
"last-specifier-wins" EXTEND2 parser is intentional mesh behavior.
These stay >~100-line or table-less by decision, not by drift.
> False positive: `strcpy` in `src/main.c` existed only in the pre-restructure
> snapshot; it is absent now and is banned by the `ci.ps1` gate.

## 3. Gate registry

| Check | Lives in | Fails build? |
|---|---|---|
| goto / banned APIs / magic literals / ADR-013 leak / format / api_proof | scripts/ci.ps1 | yes (except magic literals: report-only) |
| raw malloc/realloc/calloc outside whitelist, atoi/strtod in core, self-assign realloc, BARR lexical gates (3.5/3.6/4.1/5.2/1.7/8.5); high/medium block, notes feed this matrix | .agents/skills/c-security-audit/scripts/audit.sh | yes (called from ci.ps1) |
| clang-tidy | `scripts/ci.ps1` runs it on `include/tormin/tormin.h` when available; `include/tormin/.clang-tidy` limits the check to identifier length | best-effort; skipped with a message when unavailable |
| Compiler hardening | `CMake TORMIN_HARDEN=ON` enables strict MSVC or GCC/Clang diagnostics | yes, in `build_audit.cmd` only |
| GitHub Actions (ubuntu-24.04): same blocking policy as local CI - audit.sh pre-pass + clang-format drift gate (the kit check.sh is reference-only, its fail-on-note policy contradicts this matrix) | .github/workflows/barr-c-2018.yml | yes |

## 4. Open items (planned, not yet enforced)

- Fuzzing lane (layer 3): libFuzzer/MSVC-ASan harnesses for the 9 parse entry
  points, corpus seeded from tests/fixtures. The core's OS purity (ADR-013)
  makes these trivially portable.
- Coverage gate on protocol/ parsers (Power of 10 #9/#10).
- Allocator interface in section 2 (phase 2 of ADR-014, needs a consumer).
- Guard-state persistence and replay of known paths (ADR-010 scope note).
