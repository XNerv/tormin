# Detection family: ints-parse (numeric parsing at trust boundaries)

## Purpose
Text→number conversion is where parsers lie to callers: atoi has no failure channel and undefined
behavior on overflow, strtol without endptr accepts garbage, and any parsed value used to steer
lengths, ports, masks or limits must be validated at the boundary, not downstream.

## Patterns to look for
- `\b(atoi|atol|atof)\s*\(` anywhere in library code — CERT-INT32-C family (clang-tidy
  `cert-err34-c` catches the same syntax for C). Real cases, still present:
  `sources/tormin/protocol/dir-spec/dirhttp.c:43` — HTTP `Content-Length` from a directory mirror
  parsed with atoi (negative/garbage/UB-on-overflow); same shape at
  `sources/tormin/protocol/rend-spec/rend_client.c:1393`;
  `sources/tormin/protocol/dir-spec/consensus.c:138` — consensus `method` field;
  `sources/tormin/tormin.c:222` (port) and `:260` (HTTP status).
- `strtol[ol]?\s*\([^)]*(NULL|0)\s*,\s*\d?\d?\s*\)` — endptr discarded: `12abc` silently becomes 12.
- Missing digit-only validation before a numeric field reaches a mask or shift:
  `bits = atoi(slash + 1);` with only a range clamp. Real case:
  `sources/tormin/protocol/dir-spec/policy.c:99` — `"1.2.3.4/abc"` parses bits as 0, turning a
  malformed policy line into a /0 any-prefix accept rule (fail-open). The port range parser in the
  same file is the good example: all_digits + length cap + bounds before strtol.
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
