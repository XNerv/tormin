# ADR-006 — EXTEND2 carries [00]+[02]+[03]; the [02] digest is the r-line identity

Date: 2026-11-17. Status: accepted.
Context: extending relays reject an EXTEND2 whose legacy (RSA) identity is
all-zero, and bind the digest to the consensus r-line. The ed25519 [03]
specifier must equal the microdescriptor id line of the same relay.
Decision: always send LS [00] IPv4+port (r-line), [02] SHA1(DER(rsa-id))
(r-line identity — still distinct per relay in current consensus methods),
[03] KP_relayid_ed (microdescriptor); order per spec recommendation.
Links: docs/torspec/spec/tor-spec/create-created-cells.md (online https://spec.torproject.org/tor-spec/create-created-cells.html#extend-and-extended-messages)
