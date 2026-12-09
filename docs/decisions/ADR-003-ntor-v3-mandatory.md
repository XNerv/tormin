# ADR-003 — ntor-v3 is the client handshake under consensus method >= 37

Date: 2026-11-17. Status: accepted.
Context: microdescriptors no longer carry id rsa1024; ntor (v2) HDATA
requires NODEID = SHA1(DER(KP_relayid_rsa)), unavailable to the client for
md-only relays. ntor-v3 binds ID = KP_relayid_ed from the microdescriptor.
Decision: CREATE2/EXTEND2 use HTYPE 0x0003 whenever only ed25519 identity is
known (the normal case), ntor v2 otherwise (legacy relays).
VER: the wire string is 14 bytes ("circuit extend" without NUL) — fixed
choice for the v3 handshake domain-separation; not normative in the spec,
verified byte-compatible against the live network and official vectors.
Links: docs/torspec/spec/tor-spec/create-created-cells.md (online https://spec.torproject.org/tor-spec/create-created-cells.html#ntor-v3)
