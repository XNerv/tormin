# ADR-012 — Onion service v3: the client-side protocol

Date: 2026-11-18. Status: accepted. Refs: docs/torspec/spec/rend-spec/*.

## Context
tormin did not implement v3 onion services. The spec (rend-spec) requires
four sub-protocols: blinded credentials (KEYBLIND), HSDir selection over a
time ring (WHERE-HSDESC), the layered descriptor (DESC-OUTER +
HS-DESC-ENCRYPTION-KEYS), and the hs-ntor introduction/rendezvous handshake.

## Decisions
1. Fetch transport: a DEDICATED 3-hop circuit terminating at the HSDir +
   RELAY_BEGIN_DIR (empty body). The network refuses 1-hop requests today
   (live evidence: HTTP 503 "Rejecting single hop HS v3 descriptor
   request"); the 3-hop route resolves this inside the spec
   (tor-spec/opening-streams.md#opening-a-directory-stream).
2. HANDSHAKE_INFO: RENDEZVOUS1/2 cells arrive with 148/168 bytes because of
   the legacy random-padding rule (rendezvous-protocol.md:134-137:
   168 - 20 cookie = 148). Cell buffers use TM_RELAY_BODY_LEN; the tail is
   ignored. A 128-byte buffer silently dropped the real RENDEZVOUS2 - fixed
   and guarded by size assertions.
3. RP selection: Running+Valid+Stable; never the HSDir used for the fetch,
   never a hop of the introduction circuit, never the service's own intro
   point (by [02] digest or ip:port); rotated across attempts. Path-selection
   rationale: rendezvous-protocol.md (RP is ordinary routing) avoids
   correlation with the introduction path.
4. Intro points outside the consensus: EXTEND2 carries the descriptor's link
   specifier VERBATIM (overview.md:152-176). Consensus resolution is an
   optimization, not a spec prerequisite.
5. Two-layer envelope: implemented with a SECOND independent implementation
   in test_onion.c (cross-validated both directions); layer 1 pads to the
   "nearest multiple" of 10k bytes - the acceptance service's live descriptor
   measures 20000 (not 20480): the text wins (hsdesc-encrypt.md:41-42).
6. EXT_FIELD of the G.1 vector (zero-length extension): an artifact of the
   vector generator (CC_FIELD_REQUEST only with flow-control=2 -
   introduction-protocol.md:551-557); the client does NOT emit it.
7. Mass ed25519-id discovery (batched microdescriptors, ~90 s on first use):
   runs inside the GLOBAL budget, cached per consensus; per-attempt waits
   must not be burned by it (residual work: warm it during bootstrap).

## Consequences
- The client connects to real v3 services live (transcript: HTTP 200 in two
  independent cycles, RENDEZVOUS2 at 148 bytes, 8191 bytes of body).
- Later phases (introduction with ed25519 AUTH for restricted discovery,
  layer-2 pad discards, BEGIN_DIR on reused circuits) are recorded as
  extensions, not as open items.

Amendment (2026-12-11): the Phase-A machinery predating this decision -
the plain-DirPort descriptor fetcher (tm_hs_fetch) and its helpers - was
removed from the library: [urls] requires the anonymous BEGIN_DIR route
this ADR implements, and keeping an unauthenticated directory-fetch path
in the core contradicted decision 1. Its mock-pump role for the parse
scenarios moved into tests/unit/test_onion.c as test-local code.
Links: docs/torspec/spec/rend-spec/introduction-protocol.md,
docs/torspec/spec/rend-spec/rendezvous-protocol.md,
docs/torspec/spec/rend-spec/hsdesc-encrypt.md,
docs/torspec/spec/rend-spec/keyblinding-scheme.md,
docs/torspec/spec/rend-spec/overview.md,
docs/torspec/spec/tor-spec/opening-streams.md.
