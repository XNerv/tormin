# ADR-007 — Circuit ciphers are rolling AES-CTR streams, not per-cell IV resets

Status: accepted.
Context: "AES in counter mode with an IV of all 0 bytes" (preliminaries.md)
describes the INITIAL counter; each layer's keystream advances by 509 bytes
for every cell that crosses that hop and is never reset per cell. A
per-cell interpretation coincidentally works on the first cell of a layer
and breaks every later cell on relays beyond the first hop.
Decision: one AES-CTR stream object per (hop, direction) in the circuit
engine; sealed/opened cells advance the counter; guarded by a non-symmetric
KAT in the test suite.
Links: torspec/spec/tor-spec/preliminaries.md,
torspec/spec/tor-spec/routing-relay-cells.md (docs-relative; online
https://spec.torproject.org/tor-spec/preliminaries.html and
https://spec.torproject.org/tor-spec/routing-relay-cells.html)
