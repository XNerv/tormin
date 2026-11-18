# Module to specification map

Canonical base: https://spec.torproject.org/ . The full torspec
repository (https://gitlab.torproject.org/tpo/core/torspec.git) is vendored
verbatim at docs/torspec/ (books under docs/torspec/spec/) — cloned 2026-11-17 at commit
f23d829e701eadf7ae969e30d4483d64a3776ba1, with only the .git directory
removed; treat that tree as read-only and refresh it by re-cloning. Per-
requirement status classes and completeness: doc-mvp/04-spec-compliance.md
doc-mvp/04-spec-compliance.md (planning pack) and docs/decisions/ ADRs
for corner-case rationale.

| Module | Spec documents (paths relative to docs/) | Notes |
|---|---|---|
| include/tormin/proto.h | (multiple — citations inline) | single source of wire constants |
| cell.c, cell.h | torspec/spec/tor-spec/cell-packet-format.md | link 3/4 framing; VERSIONS keeps 2-byte CircID |
| relaymsg.c | torspec/spec/tor-spec/relay-cells.md | envelope + padding (4 zeros + random) |
| channel.c/h | torspec/spec/tor-spec/negotiating-channels.md, torspec/spec/tor-spec/channels.md | client never authenticates; NETINFO other_addr (ADR-001) |
| tls.c | torspec/spec/tor-spec/negotiating-channels.md | TLS1.2+/1.3, in-protocol trust (ADR-010) |
| cert.c | torspec/spec/cert-spec.md, torspec/spec/tor-spec/channels.md | chain type4->5 + SHA256(TLS cert); expiry checked |
| ntor.c | torspec/spec/tor-spec/create-created-cells.md | ntor + ntor-v3 incl. CM/VER (ADR-003) |
| crypto.c | torspec/spec/tor-spec/preliminaries.md, torspec/spec/tor-spec/setting-circuit-keys.md | AES-CTR streams, HKDF KDF, SHAKE |
| circuit.c | torspec/spec/tor-spec/routing-relay-cells.md, torspec/spec/tor-spec/relay-cells.md | rolling keystream + digest chaining (ADR-007) |
| build.c | torspec/spec/tor-spec/creating-circuits.md, torspec/spec/tor-spec/relay-early.md, torspec/spec/tor-spec/create-created-cells.md | CREATE2 + EXTEND2 x2 in RELAY_EARLY |
| timeouts/limits | (engineering budgets, not normative) | named in proto.h budgets section |
| client.c streams | torspec/spec/tor-spec/opening-streams.md, torspec/spec/tor-spec/streams.md, torspec/spec/tor-spec/closing-streams.md, torspec/spec/tor-spec/flow-control.md | BEGIN/CONNECTED/DATA/END(1B)/SENDME (ADR-009) |
| client.c RESOLVE | torspec/spec/tor-spec/remote-hostname-lookup.md | sid-correlated answers (ADR-009) |
| teardown paths | torspec/spec/tor-spec/tearing-down-circuits.md | reason NONE on client destroy (side-channel rule) |
| authcerts.c | torspec/spec/dir-spec/general-use-http-urls.md, torspec/spec/dir-spec/creating-key-certificates.md | authorities, keys/all union (ADR-005) |
| consensus.c | torspec/spec/dir-spec/consensus-formats.md, torspec/spec/dir-spec/computing-consensus.md, torspec/spec/dir-spec/netdoc.md | parse + raw-digest RSA quorum (ADR-004) |
| rend.c, rend.h | torspec/spec/rend-spec/encoding-onion-addresses.md, torspec/spec/rend-spec/deriving-keys.md, torspec/spec/rend-spec/keyblinding-scheme.md, torspec/spec/rend-spec/hsdesc-outer.md, torspec/spec/rend-spec/shared-random.md | v3 onion services PHASE A: address codec + torsion check, KEYBLIND blinding and subcredential, TIME-PERIODS, WHERE-HSDESC ranking, /tor/hs/3/<z> fetch, DESC-OUTER validation. Descriptor decryption is PHASE B. |
| microdesc.c | torspec/spec/dir-spec/computing-microdescriptors.md, torspec/spec/dir-spec/general-use-http-urls.md | batching/sorting/digest-verify (ADR-008) |
| dirhttp.c, net.c | torspec/spec/dir-spec/client-operation.md | HTTP/1.0 GET+Host; HTTPS mirrors |
| bootstrap.c, cache.c | torspec/spec/dir-spec/client-operation.md, torspec/spec/dir-spec/directory-cache-operation.md | fetch order and caching |
| policy.c | torspec/spec/dir-spec/computing-microdescriptors.md, torspec/spec/dir-spec/server-descriptor-format.md#item:accept | exit summaries guessed by client, enforced by exit (ADR-011) |
| pathsel.c | torspec/spec/path-spec/path-selection-constraints.md, torspec/spec/path-spec/detecting-route-manipulation.md, torspec/spec/guard-spec/algorithm.md | flags, /16, BadExit; simplified weighting |
| socks.c | torspec/spec/socks-extensions.md, torspec/spec/http-connect.md | CONNECT, RESOLVE F0/F1, optimistic data |
| main.c | — | CLI wiring only |

All `torspec/spec/...` paths resolve against this `docs/` directory into the
read-only vendored clone (docs/torspec/). Online equivalents live at
https://spec.torproject.org/ .
