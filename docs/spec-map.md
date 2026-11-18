# Module to specification map

Canonical base: https://spec.torproject.org/ . The full torspec
repository (https://gitlab.torproject.org/tpo/core/torspec.git) is vendored
verbatim at docs/torspec/ (books under docs/torspec/spec/) — cloned 2026-11-17 at commit
f23d829e701eadf7ae969e30d4483d64a3776ba1, with only the .git directory
removed; treat that tree as read-only and refresh it by re-cloning. Per-
requirement status classes and completeness: doc-mvp/04-spec-compliance.md
doc-mvp/04-spec-compliance.md (planning pack) and docs/decisions/ ADRs
for corner-case rationale.

| Module | Spec pages | Notes |
|---|---|---|
| include/tormin/proto.h | multiple (constant citations inline) | single source of wire constants |
| cell.c, cell.h | tor-spec/cell-packet-format | link 3/4 framing; VERSIONS v0 special case |
| relaymsg.c | tor-spec/relay-cells | header envelope + padding (4 zeros + random) |
| channel.c/h | tor-spec/negotiating-channels, channels | client never authenticates; NETINFO other_addr (ADR-001) |
| tls.c | tor-spec/negotiating-channels | TLS1.2+/TLS1.3, in-protocol trust (ADR-010) |
| cert.c | cert-spec + channel cert types | chain 4->5 + SHA256(TLS cert) binding; expiry checked |
| ntor.c | tor-spec/create-created-cells | ntor + ntor-v3 incl. CM/VER (ADR-003) |
| crypto.c | tor-spec/preliminaries, setting-circuit-keys | AES-CTR streams, HKDF, SHAKE-KDF |
| circuit.c, build/internal | tor-spec/routing-relay-cells + ADR-007 | rolling keystream layers + digest chaining |
| build.c | tor-spec/creating-circuits, relay-early | CREATE2 + 2x EXTEND2 in RELAY_EARLY |
| timeouts/limits | (engineering, not normative) | named in proto.h budgets section |
| client.c | tor-spec/opening-streams, closing-streams, streams | BEGIN/CONNECTED/DATA/END(1-byte)/SENDME windows (ADR-009) |
| client.c RESOLVE | tor-spec/remote-hostname-lookup | sid-correlated answers (ADR-009) |
| destroy paths | tor-spec/tearing-down-circuits | reason NONE always (side-channel rule) |
| authcerts.c | dir-spec/general-use-http-urls, key-certs | authorities, keys/all union (ADR-005) |
| consensus.c | dir-spec/consensus-formats, network-status-transitions | parse + raw-digest RSA quorum (ADR-004) |
| microdesc.c | dir-spec/microdesc-format, general-use-http-urls | batching/sorting/digest-verify (ADR-008) |
| dirhttp.c, net.c | dir-spec/client-operation (HTTP fetch part) | HTTP/1.0 GET+Host; HTTPS mirrors |
| bootstrap.c | dir-spec/client-operation | fetch order, caching (docs on cache.c) |
| pathsel.c | path-spec (subset), guard flags | flags + /16 + BadExit exclusion; simplified weighting |
| socks.c | socks-extensions | CONNECT, RESOLVE F0/F1, optimistic data |
| main.c | — | CLI wiring only |
