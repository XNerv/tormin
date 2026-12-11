# Decision records

These ADRs record protocol corner cases where the written specification is subtle or the field evidence was decisive, plus a few repository-wide engineering decisions (ADR-013..016). Code comments cite these files instead of restating history; the shared format is in [README.md](README.md).

- [ADR-001 — NETINFO other_addr must carry the peer address](ADR-001-netinfo-other-addr.md)
- [ADR-002 — Exit policy comes from microdescriptors in md-flavored consensus](ADR-002-microdesc-policy.md)
- [ADR-003 — ntor-v3 is the client handshake under consensus method >= 37](ADR-003-ntor-v3-mandatory.md)
- [ADR-004 — Directory RSA signatures are PKCS#1 over the RAW digest](ADR-004-raw-digest-signatures.md)
- [ADR-005 — /tor/keys/all answers partial views; fetch must union authorities](ADR-005-keys-all-union.md)
- [ADR-006 — EXTEND2 carries [00]+[02]+[03]; the [02] digest is the r-line identity](ADR-006-extend2-link-specifiers.md)
- [ADR-007 — Circuit ciphers are rolling AES-CTR streams, not per-cell IV resets](ADR-007-rolling-keystream.md)
- [ADR-008 — Microdescriptor batches: ascending unpadded-b64 URLs, concatenated responses](ADR-008-md-batching.md)
- [ADR-009 — BEGIN/RESOLVE/RESOLVED/CONNECTED use current v3 wire formats](ADR-009-stream-formats.md)
- [ADR-010 — Scope: client-only MVP; deferred subsystems](ADR-010-scope.md)
- [ADR-011 — Exit policy: summary guesses client-side, relay enforces](ADR-011-exit-policy.md)
- [ADR-012 — Onion service v3: the client-side protocol](ADR-012-onion-v3-client.md)
- [ADR-013 — Backend interfaces are public; the product implements none](ADR-013-backend-interfaces.md)
- [ADR-014 — Allocation discipline: wrappers + gate, not an injected allocator](ADR-014-allocation-discipline.md)
- [ADR-015 — Document parsing fails closed; junk never becomes a guessed value](ADR-015-fail-closed-parsing.md)
- [ADR-016 — Vendored torspec: the full clone is kept verbatim](ADR-016-torspec-vendoring.md)
- [ADR-017 — Symbol naming: the tm_ tag, the spec's abbreviations, and the rename scope](ADR-017-symbol-naming.md)
