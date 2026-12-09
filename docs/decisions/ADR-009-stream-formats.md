# ADR-009 — BEGIN/RESOLVE/RESOLVED/CONNECTED use current v3 wire formats

Date: 2026-11-17. Status: accepted.
Context: the current spec replaced the legacy length-prefixed BEGIN layout:
BEGIN body is the NUL-terminated string "addr:port" (+optional FLAGS);
RESOLVE is a NUL-terminated hostname on a nonzero StreamID; RESOLVED is a
list of TYPE|LENGTH|VALUE|TTL answers; CONNECTED carries ADDR(4)|TTL(4) or
nothing at all.
Decision: implement exactly these layouts in builder and parser, with
byte-level scenario tests per field.
Links: docs/torspec/spec/tor-spec/opening-streams.md,
docs/torspec/spec/tor-spec/remote-hostname-lookup.md,
docs/torspec/spec/tor-spec/closing-streams.md (online at
https://spec.torproject.org/tor-spec/opening-streams.html etc.)
