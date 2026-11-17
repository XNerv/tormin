# ADR-009 — BEGIN/RESOLVE/RESOLVED/CONNECTED use current v3 wire formats

Status: accepted.
Context: the current spec replaced the legacy length-prefixed BEGIN layout:
BEGIN body is the NUL-terminated string "addr:port" (+optional FLAGS);
RESOLVE is a NUL-terminated hostname on a nonzero StreamID; RESOLVED is a
list of TYPE|LENGTH|VALUE|TTL answers; CONNECTED carries ADDR(4)|TTL(4) or
nothing at all.
Decision: implement exactly these layouts in builder and parser, with
byte-level scenario tests per field.
Links: https://spec.torspec canonical: tor-spec/opening-streams.html ,
tor-spec/remote-hostname-lookup.html , tor-spec/closing-streams.html (1-byte END)
