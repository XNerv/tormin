# Module to specification map

Canonical base: https://spec.torproject.org/ . The full torspec
repository (https://gitlab.torproject.org/tpo/common/torspec.git) is vendored
verbatim at docs/torspec/ (books under docs/torspec/spec/) — cloned 2026-11-17 at commit
f23d829e701eadf7ae969e30d4483d64a3776ba1, with only the .git directory
removed; treat that tree as read-only and refresh it by re-cloning. Per-
requirement status classes and completeness: doc-mvp/04-spec-compliance.md
doc-mvp/04-spec-compliance.md (planning pack) and docs/decisions/ ADRs
for corner-case rationale.

Directories: under `sources/tormin/protocol/`, each `<book>/` directory implements the
torspec book of the same name
as its PRIMARY anchor (secondary citations stay in file banners); `sources/tormin/protocol/common/`
holds cross-book plumbing (proto.h registry, util, net); `sources/tormin/protocol/ext-spec/` holds
implementations of the loose torspec documents; `sources/tormin/tormin.c` is the public-API
facade and the CLI (no normative content). Internal headers sit beside their
module (CODING_STYLE rule 10). OS and crypto work crosses the `include/tormin/tormin.h` section 2 interfaces only (ADR-013); reference backends live in sources/tormin-cli/backends/.

| Module | Spec documents (paths relative to docs/) | Notes |
|---|---|---|
| sources/tormin/protocol/common/proto.h | (multiple — citations inline) | single source of wire constants |
| sources/tormin/protocol/tor-spec/cell.c/h | torspec/spec/tor-spec/cell-packet-format.md | link 3/4 framing; VERSIONS keeps 2-byte CircID |
| sources/tormin/protocol/tor-spec/relaymsg.c/h | torspec/spec/tor-spec/relay-cells.md | envelope + padding (4 zeros + random) |
| sources/tormin/protocol/tor-spec/channel.c/h | torspec/spec/tor-spec/negotiating-channels.md, torspec/spec/tor-spec/channels.md | client never authenticates; NETINFO other_addr (ADR-001) |
| sources/tormin/protocol/tor-spec/tls.c/h | torspec/spec/tor-spec/negotiating-channels.md | TLS1.2+/1.3, in-protocol trust (ADR-010) |
| sources/tormin/protocol/tor-spec/cert.c/h | torspec/spec/cert-spec.md, torspec/spec/tor-spec/channels.md | chain type4->5 + SHA256(TLS cert); expiry checked |
| sources/tormin/protocol/tor-spec/ntor.c/h | torspec/spec/tor-spec/create-created-cells.md | ntor + ntor-v3 incl. CM/VER (ADR-003); v3 flavour cites rend-spec/key-establishment |
| sources/tormin/protocol/tor-spec/crypto.c/h | torspec/spec/tor-spec/preliminaries.md, torspec/spec/tor-spec/setting-circuit-keys.md | AES-CTR streams, HKDF KDF, SHAKE |
| sources/tormin/protocol/tor-spec/circuit.c/h | torspec/spec/tor-spec/routing-relay-cells.md, torspec/spec/tor-spec/relay-cells.md | rolling keystream + digest chaining (ADR-007) |
| sources/tormin/protocol/tor-spec/build.c | torspec/spec/tor-spec/creating-circuits.md, torspec/spec/tor-spec/relay-early.md, torspec/spec/tor-spec/create-created-cells.md | CREATE2 + EXTEND2 x2 in RELAY_EARLY; shares struct via sources/tormin/protocol/tor-spec/client_internal.h |
| sources/tormin/protocol/tor-spec/client.c/h streams | torspec/spec/tor-spec/opening-streams.md, torspec/spec/tor-spec/streams.md, torspec/spec/tor-spec/closing-streams.md, torspec/spec/tor-spec/flow-control.md | BEGIN/CONNECTED/DATA/END(1B)/SENDME (ADR-009) |
| sources/tormin/protocol/tor-spec/client.c RESOLVE | torspec/spec/tor-spec/remote-hostname-lookup.md | sid-correlated answers (ADR-009) |
| sources/tormin/protocol/tor-spec/client.c teardown | torspec/spec/tor-spec/tearing-down-circuits.md | reason NONE on client destroy (side-channel rule) |
| sources/tormin/protocol/dir-spec/authcerts.c/h | torspec/spec/dir-spec/general-use-http-urls.md, torspec/spec/dir-spec/creating-key-certificates.md | authorities, keys/all union (ADR-005) |
| sources/tormin/protocol/dir-spec/consensus.c/h | torspec/spec/dir-spec/consensus-formats.md, torspec/spec/dir-spec/computing-consensus.md, torspec/spec/dir-spec/netdoc.md | parse + raw-digest RSA quorum (ADR-004) |
| sources/tormin/protocol/dir-spec/microdesc.c/h | torspec/spec/dir-spec/computing-microdescriptors.md, torspec/spec/dir-spec/general-use-http-urls.md | batching/sorting/digest-verify (ADR-008) |
| sources/tormin/protocol/dir-spec/dirhttp.c/h + sources/tormin/protocol/common/net.c | torspec/spec/dir-spec/client-operation.md | HTTP/1.0 GET+Host; HTTPS mirrors |
| sources/tormin/protocol/dir-spec/bootstrap.c/h, sources/tormin/protocol/dir-spec/cache.c/h | torspec/spec/dir-spec/client-operation.md, torspec/spec/dir-spec/directory-cache-operation.md | fetch order and caching |
| sources/tormin/protocol/dir-spec/fallback_dirs.c | torspec/spec/dir-spec/general-use-http-urls.md | generated table from tor-0.4.9.17 fallback_dirs.inc |
| sources/tormin/protocol/dir-spec/policy.c/h | torspec/spec/dir-spec/computing-microdescriptors.md, torspec/spec/dir-spec/server-descriptor-format.md#item:accept | exit summaries guessed by client, enforced by exit (ADR-011) |
| sources/tormin/protocol/path-spec/pathsel.c/h | torspec/spec/path-spec/path-selection-constraints.md, torspec/spec/path-spec/detecting-route-manipulation.md, torspec/spec/guard-spec/algorithm.md | primary path-spec; guard-spec algorithm secondary (both cited in banner) |
| sources/tormin/protocol/rend-spec/rend.c/h | torspec/spec/rend-spec/encoding-onion-addresses.md, torspec/spec/rend-spec/deriving-keys.md, torspec/spec/rend-spec/keyblinding-scheme.md, torspec/spec/rend-spec/hsdesc-outer.md, torspec/spec/rend-spec/shared-random.md | v3 addresses: codec + torsion check, KEYBLIND blinding and subcredential, TIME-PERIODS, WHERE-HSDESC ranking, /tor/hs/3/<z> fetch, DESC-OUTER validation |
| sources/tormin/protocol/rend-spec/rend_client.c/h | torspec/spec/rend-spec/overview.md, torspec/spec/rend-spec/rendezvous-protocol.md, torspec/spec/rend-spec/introduction-protocol.md, torspec/spec/rend-spec/hsdesc-formats.md | client engine: descriptor fetch/decrypt, ESTABLISH/RENDEZVOUS, intro-point streams (PHASE B) |
| sources/tormin/protocol/rend-spec/rend_intro.c | torspec/spec/rend-spec/introduction-protocol.md, torspec/spec/rend-spec/hsdesc-encrypt.md | descriptor envelope crypto, INTRODUCE1, hs-ntor; rend-spec/hspow cited where PoW parameters apply |
| sources/tormin/protocol/rend-spec/rend_e2e.h | torspec/spec/rend-spec/introduction-protocol.md, torspec/spec/rend-spec/rendezvous-protocol.md | per-cell end-to-end layer (header-only) |
| sources/tormin/protocol/ext-spec/socks.c/h | torspec/spec/socks-extensions.md, torspec/spec/http-connect.md | CONNECT, RESOLVE F0/F1, optimistic data (loose docs, not a book) |
| sources/tormin-cli/main.c | — | CLI wiring only |
| sources/tormin/tormin.c | — | public-API facade over the books above (incl. the onion-services family) |

All `torspec/spec/...` paths resolve against this `docs/` directory into the
read-only vendored clone (docs/torspec/). Online equivalents live at
https://spec.torproject.org/ .
