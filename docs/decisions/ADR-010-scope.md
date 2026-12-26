# ADR-010 — Scope: client-only MVP; deferred subsystems

Date: 2026-11-17. Status: accepted.
Context: a first implementation proves protocol fidelity fastest when it
stays client-only; subsystems beyond the core path add surface before the
core has live evidence.
Decision: ship a client-only MVP; record the rest as documented gaps.
In scope: directory bootstrap, channels, ntor/ntor-v3 circuits (3 hops),
streams, RESOLVE, SOCKS5, and the v3 onion-service client side (ADR-012).
Deferred (documented gaps with spec refs): link/circuit padding (incl.
link 5), congestion control, guard persistence & vanguards, authenticated
directory transport (HTTPS/diffs), ExtORPort, control
port, HTTP CONNECT front-end, and the onion-service hosting side plus
AUTH-restricted introductions (ADR-012). Concrete planned hardening items
are listed in docs/COMPLIANCE.md section 5.
Security note: no guard state means every process run samples fresh
guards — fine for a client PoC, NOT recommended for production use.
Links: docs/COMPLIANCE.md (section 5, planned hardening),
docs/decisions/ADR-012-onion-v3-client.md (onion-service client and its
recorded extensions).
