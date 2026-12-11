# DESIGN — specification <-> implementation map (summary)

The authoritative per-requirement status lives in docs/spec-map.md and the
ADRs under docs/decisions/; this page orients a newcomer. Canonical
spec: https://spec.torproject.org/ (repository mirror: docs/torspec/spec/).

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
| directory stack | dir-spec | bootstrap.c sequencing, cache.c state, authcerts/consensus/microdesc fetch+verify (ADRs 005/008) |
| policy.c | docs/torspec/spec/dir-spec/computing-microdescriptors.md#item:p + server-descriptor-format.md#item:accept | compact summary + ordered exact rules, fail-closed (ADR-011) |
| pathsel.c | path-spec (subset) | flags, /16, BadExit excluded, bandwidth weights simplified |
| build.c | creating-circuits, relay-early | CREATE2 + EXTEND2 x2 in RELAY_EARLY |
| client.c | opening/closing-streams, flow-control, remote-hostname-lookup | 1-byte END (ADR-009); legacy windows with v1 SENDME support |
| socks.c | socks-extensions | CONNECT, RESOLVE F0/F1, optimistic data forwarded |
| mocknet (tests/) | — | in-process dir + relay mesh; strict-to-spec double |

## Canonical flow

```text
bootstrap: GET /tor/keys/all (union of views) -> GET /tor/status-vote/current/consensus-microdesc
           -> verify directory-signatures (quorum) -> validity window
           -> per candidate hop: GET /tor/micro/d/<b64>-... (batch <= 64 per GET, spec ceiling 92 - ADR-008 amended 2026-12-09)
circuit:   TCP -> TLS1.2/1.3 -> VERSIONS -> CERTS (chain vs consensus ed id)
           -> AUTH_CHALLENGE (ignored; no client auth) -> NETINFO (other_addr = peer)
           -> CREATE2 (ntor-v3) -> hop1 keys
           -> RELAY_EARLY EXTEND2 x2 (via hop1/hop2) -> 3-hop circuit
stream:    BEGIN("addr:port NUL") -> CONNECTED -> DATA (windows + SENDME v1) -> END
```

## Design decisions (see docs/decisions/ ADR-001..016)
1. One channel to the guard; every later hop reached via EXTEND2 (never a
   direct CREATE2 to non-guards).
2. Synchronous, single-threaded data path with poll-driven pumps; directory
   fetching sequential to respect rate limits.
3. Trust derives from signed directory documents (consensus quorum,
   microdesc SHA-256 binding, CERTS chain), not from TLS chains.
4. The mock relay mesh is a spec-strict double, never a mirror of
   implementation shortcuts: wire-format bugs in the client must fail there.
