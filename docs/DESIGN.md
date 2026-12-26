# DESIGN - architecture overview

This page orients a newcomer. The authoritative per-module anchors are
[spec-map.md](spec-map.md); decision rationale is in the ADRs under
docs/decisions/. Canonical spec: https://spec.torproject.org/ (repository
mirror: docs/torspec/spec/).

## Modules and what they cover

| Module | Covers | Notes |
|---|---|---|
| proto.h | all wire constants | each block cites its spec page |
| crypto.c | preliminaries: SHA-1/256, SHA3/SHAKE, HMAC, AES-128/256-CTR, X25519, ed25519, RSA raw-digest PKCS#1, HKDF-Expand | raw-digest scheme: ADR-004 |
| cell.c | cell-packet-format | link3/4 framing; VERSIONS keeps 2-byte CircID |
| relaymsg.c | relay-cells envelope | cmd/rec2/sid/digest4/len + 4-zeros+random padding |
| cert.c | cert-spec + channel cert types | chain type4->type5 + SHA256(TLS DER); expiry enforced |
| ntor.c | create-created-cells: ntor and ntor-v3 | VER "circuit extend" (14B), CM=[00]; ADR-003 |
| circuit.c | routing-relay-cells, setting-circuit-keys | rolling keystream per layer (ADR-007), chained digests |
| channel.c + tls.c | negotiating-channels | client never authenticates; NETINFO other_addr (ADR-001) |
| directory stack | dir-spec | bootstrap.c sequencing, cache.c state, authcerts/consensus/microdesc fetch+verify (ADRs 005/008), dirhttp and fallback-dir transport |
| policy.c | computing-microdescriptors, server-descriptor-format | compact port summary + ordered exact rules, fail-closed (ADR-011) |
| pathsel.c | path-spec (subset) | flags, /16, BadExit excluded, bandwidth weights simplified |
| build.c | creating-circuits, relay-early | CREATE2 + EXTEND2 x2 in RELAY_EARLY |
| client.c | opening/closing-streams, flow-control, remote-hostname-lookup | 1-byte END (ADR-009); legacy windows with v1 SENDME support |
| socks.c | socks-extensions | CONNECT, RESOLVE F0/F1, optimistic data forwarded |
| rend.c / rend_client.c / rend_intro.c / rend_e2e.h | rend-spec: addresses, key blinding, descriptor fetch/decrypt, introduction and rendezvous, hs-ntor, end-to-end cell layer | v3 onion client (ADR-012) |
| mocknet (tests/) | — | in-process dir + relay mesh; strict-to-spec double |

## Canonical flow

```text
bootstrap: GET /tor/keys/all (union of views) -> GET /tor/status-vote/current/consensus-microdesc
           -> verify directory-signatures (quorum) -> validity window
           -> per candidate hop: GET /tor/micro/d/<b64>-... (batch <= 64 per GET, spec ceiling 92; ADR-008)
circuit:   TCP -> TLS1.2/1.3 -> VERSIONS -> CERTS (chain vs consensus ed id)
           -> AUTH_CHALLENGE (ignored; no client auth) -> NETINFO (other_addr = peer)
           -> CREATE2 (ntor-v3) -> hop1 keys
           -> RELAY_EARLY EXTEND2 x2 (via hop1/hop2) -> 3-hop circuit
onion:     dedicated BEGIN_DIR circuit -> fetch + decrypt descriptor
           -> introduce via introduction circuit -> rendezvous -> hs-ntor -> stream
stream:    BEGIN("addr:port NUL") -> CONNECTED -> DATA (windows + SENDME v1) -> END
```

## Design decisions

The ADR range is ADR-001..017 (docs/decisions/index.md).

1. One channel to the guard; every later hop is reached via EXTEND2 (never a
   direct CREATE2 to non-guards).
2. Synchronous, single-threaded data path with poll-driven pumps; directory
   fetching is sequential to respect rate limits.
3. Trust derives from signed directory documents (consensus quorum,
   microdesc SHA-256 binding, CERTS chain), not from TLS chains.
4. The mock relay mesh is a spec-strict double, never a mirror of
   implementation shortcuts: wire-format bugs in the client must fail there.
5. OS, clock, storage, crypto and TLS cross the public backend interfaces
   declared in include/tormin/tormin.h section 2 (ADR-013); the protocol
   core under sources/tormin/protocol/ stays pure C99.

## Known limits

Client-only (no relay or onion-service hosting), one circuit per client
instance for regular streams (onion attempts build their own),
no guard persistence, no link/circuit padding or congestion control, no
control port or HTTP CONNECT front-end, and no PoW defenses. ADR-010
records the scope; ADR-012 records the onion-service extensions; current
open compliance items are listed in COMPLIANCE.md.
