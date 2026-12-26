# ADR-012 — Onion service v3: the client-side protocol

Date: 2026-11-18. Status: accepted. Refs: docs/torspec/spec/rend-spec/*.

## Context
The rend-spec v3 onion-service protocol requires four sub-protocols: blinded
credentials (KEYBLIND), HSDir selection over a time ring (WHERE-HSDESC), the
layered descriptor (DESC-OUTER + HS-DESC-ENCRYPTION-KEYS), and the hs-ntor
introduction/rendezvous handshake.

## Decisions
1. Fetch transport: a DEDICATED 3-hop circuit terminating at the HSDir +
   RELAY_BEGIN_DIR (empty body). The network refuses 1-hop requests (live
   evidence: HTTP 503 "Rejecting single hop HS v3 descriptor request"); the
   3-hop route resolves this inside the spec
   (tor-spec/opening-streams.md#opening-a-directory-stream).
2. HANDSHAKE_INFO: RENDEZVOUS1/2 cells arrive with 148/168 bytes because of
   the legacy random-padding rule (rendezvous-protocol.md:
   168 - 20 cookie = 148). Cell buffers use TM_RELAY_BODY_LEN and ignore the
   tail; size assertions guard the layouts.
3. RP selection: Running+Valid+Stable; never the HSDir used for the fetch,
   never a hop of the introduction circuit, never the service's own intro
   point (by [02] digest or ip:port); rotated across attempts. Path-selection
   rationale: rendezvous-protocol.md (RP is ordinary routing) avoids
   correlation with the introduction path.
4. Intro points outside the consensus: EXTEND2 carries the descriptor's link
   specifier VERBATIM (overview.md). Consensus resolution is an
   optimization, not a spec prerequisite.
5. Two-layer envelope: implemented with a SECOND independent implementation
   in test_onion.c (cross-validated both directions); layer 1 pads to the
   "nearest multiple" of 10k bytes - the acceptance service's live descriptor
   measures 20000 (not 20480): the text wins (hsdesc-encrypt.md).
6. EXT_FIELD of the G.1 vector (zero-length extension): an artifact of the
   vector generator (CC_FIELD_REQUEST only with flow-control=2 -
   introduction-protocol.md); the client does NOT emit it.
7. Mass ed25519-id discovery (batched microdescriptors, ~90 s on first use):
   runs inside the GLOBAL budget, cached per consensus; per-attempt waits
   must not be burned by it (residual work: warm it during bootstrap).
8. The library has no plain-DirPort (Phase-A) descriptor fetcher: the
   anonymous BEGIN_DIR route in decision 1 is the only descriptor fetcher.
   The parse scenarios use a test-local mock pump in tests/unit/test_onion.c.

## Consequences
- The client connects to real v3 services live (transcript: HTTP 200 in two
  independent cycles, RENDEZVOUS2 at 148 bytes, 8191 bytes of body).
- Later phases (introduction with ed25519 AUTH for restricted discovery,
  layer-2 pad discards, BEGIN_DIR on reused circuits) are recorded as
  extensions, not as open items.

Links: docs/torspec/spec/rend-spec/introduction-protocol.md,
docs/torspec/spec/rend-spec/rendezvous-protocol.md,
docs/torspec/spec/rend-spec/hsdesc-encrypt.md,
docs/torspec/spec/rend-spec/keyblinding-scheme.md,
docs/torspec/spec/rend-spec/overview.md,
docs/torspec/spec/tor-spec/opening-streams.md.
