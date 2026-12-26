# Detection family: ints-parse (numeric parsing at trust boundaries)

## Purpose
Text→number conversion is where parsers lie to callers: atoi has no failure channel and undefined
behavior on overflow, strtol without endptr accepts garbage, and any parsed value used to steer
lengths, ports, masks or limits must be validated at the boundary, not downstream.

## Patterns to look for
- `\b(atoi|atol|atof|strtod)\s*\(` anywhere in library code — CERT-INT32-C family (clang-tidy
  `cert-err34-c` catches the same syntax for C). No raw `atoi`/`atol`/`atof`/`strtod` call
  exists in `sources/`; keep the grep as a regression check.
- `strtol[ol]?\s*\([^)]*(NULL|0)\s*,\s*\d?\d?\s*\)` — endptr discarded: `12abc` silently becomes 12.
  Current sites to review: `common/util.c` (`tm_parse_portlist`), `dir-spec/policy.c`
  (digit slices validated before conversion), `dir-spec/consensus.c` (`HSDir=`/`Bandwidth=`),
  and `rend-spec/rend.c` (numeric descriptor fields). Their headers document the leniency;
  changes there are candidates, not automatically clean.
- Missing digit-only validation before a numeric field reaches a mask or shift:
  `bits = atoi(slash + 1);` with only a range clamp. Current good example at the same
  shape: `sources/tormin/protocol/dir-spec/policy.c` — `"1.2.3.4/abc"` must fail
  closed (the comment in `policy.c` names the old atoi silent-0 = /0 fail-open hazard);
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
