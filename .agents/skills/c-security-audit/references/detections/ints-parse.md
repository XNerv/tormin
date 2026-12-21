# Detection family: ints-parse (numeric parsing at trust boundaries)

## Purpose
Text→number conversion is where parsers lie to callers: atoi has no failure channel and undefined
behavior on overflow, strtol without endptr accepts garbage, and any parsed value used to steer
lengths, ports, masks or limits must be validated at the boundary, not downstream.

## Patterns to look for
- `\b(atoi|atol|atof|strtod)\s*\(` anywhere in library code — CERT-INT32-C family (clang-tidy
  `cert-err34-c` catches the same syntax for C). Snapshot pin: HEAD
  `54d19ebafb27055d6d803b54b0f300c873ab1608` (2026-12-20). Verified at that pin:
  **no raw `atoi`/`atol`/`atof`/`strtod` call exists anywhere in `sources/`** (grep-verified,
  including the files an earlier draft cited — `dirhttp.c:43`, `rend_client.c:1393`,
  `consensus.c:138`, `tormin.c:222`/`:260` are now unrelated code; those citations were stale
  and are removed, not re-pinned). The old cases are fixed, not still present.
- `strtol[ol]?\s*\([^)]*(NULL|0)\s*,\s*\d?\d?\s*\)` — endptr discarded: `12abc` silently becomes 12.
- Missing digit-only validation before a numeric field reaches a mask or shift:
  `bits = atoi(slash + 1);` with only a range clamp. Current good example at the same
  shape: `sources/tormin/protocol/dir-spec/policy.c:162-171` — `"1.2.3.4/abc"` must fail
  closed (the comment at `:164-165` names the old atoi silent-0 = /0 fail-open hazard);
  the code uses `tm_parse_num` with a digit-only, bounds-checked parse instead.
- `\b(strcpy|strcat|sprintf|vsprintf)\s*\(` — CERT-STR31-C (skip where a CI gate already bans them).

## Confirming evidence required
Show the source of the string is external input (trace the variable back to a socket/file/argv
read); show the parsed value's use (length? policy? port?); confirm no upstream length/range check
already rejects the malformed token.

## Common false positives
- atoi on argv in a CLI main (low severity, report as note) vs. in the library core (finding).
- sscanf with a checked return value and width-limited `%9d` style fields — usually safe, verify
  the check exists (`!= expected-count` → error path).
- Parsed values that are only logged — no boundary crossed, drop the finding.
