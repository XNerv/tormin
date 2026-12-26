# ADR-015 — Document parsing fails closed; junk never becomes a guessed value

Date: 2026-11-19. Status: accepted.
Context: three families of the same mistake were found. atoi() answered
network text (Content-Length in the directory HTTP head and the onion-service
fetch, consensus-method, CIDR bits in policy lines) — atoi cannot report
failure, so "Content-Length: abc" became a 0-byte body, overflow was undefined
behavior, and "1.2.3.4/abc" silently became a /0 (whole-address-space) policy
rule. Separately, a failed realloc while appending a policy line skipped the
line and kept parsing, so the exit-policy view of a relay became MORE
permissive under memory pressure. Every case is fail-open on hostile input —
the exact opposite of what a client consuming unauthenticated directory HTTP
must do.
Decision: length, port, status and policy-bound conversions go through
`tm_parse_num(s, len, lo, hi, out)` in
`sources/tormin/protocol/common/util.c`: slice-bounded, digits
only (sign and trailing garbage rejected), overflow fails closed, and the
value must lie in the protocol-declared range (proto.h ceilings such as
DIR_BODY_MAX). A malformed status line, Content-Length, consensus-method or
policy line aborts the transaction or the whole document — the fetcher then
moves to the next authority exactly as it does for a failed signature check.
OOM during document parsing aborts the parse; a policy line is never dropped
silently. The HTTP status parse in the public facade keeps its lenient shape
by contract: a parse failure yields 0, which the 2xx rule rejects anyway.
Some older field parsers still use `strtol`/`strtoull(..., NULL, 10)` or
`sscanf` (port lists in `common/util.c`, `HSDir=`/`Bandwidth=` in
`dir-spec/consensus.c`, numeric onion descriptor fields in `rend-spec/rend.c`,
HTTP status lines); their headers state the leniency.
New numeric fields use `tm_parse_num`.
Consequences: hostile or truncated directory responses produce a clean retry
instead of a short read, an over-long read or a wrong route; the behavior is
testable (test_util `t_num` vectors, test_policy "/abc" case), and the
blocking audit.sh `ints-parse` gate keeps the atoi family out of the core. The
cost is a few more "try next authority" rounds against broken mirrors.
Links: sources/tormin/protocol/common/util.c (tm_parse_num), docs/CODING_STYLE.md, ADR-014,
docs/torspec/spec/dir-spec/standards-compliance.md (HTTP head fields),
docs/torspec/spec/dir-spec/computing-microdescriptors.md#item:p.
