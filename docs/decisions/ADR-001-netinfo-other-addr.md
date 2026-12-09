# ADR-001 — NETINFO other_addr must carry the peer address

Date: 2026-11-17. Status: accepted.
Context: relays silently discard channels whose NETINFO cell leaves
other_addr zeroed: real-world symptom was an established TCP+TLS handshake
with total silence afterwards. Reference: docs/torspec/spec/tor-spec/negotiating-channels.md (NETINFO cells).
Decision: the client sends other_addr = family 4 (IPv4), the peer's address,
obtained from the connect target (tm_chan_set_peer_ipv4).
Consequences: keep the API; a regression test asserts the exact 11-byte body.
Links: docs/torspec/spec/tor-spec/negotiating-channels.md (online https://spec.torproject.org/tor-spec/negotiating-channels.html#netinfo-cells)
