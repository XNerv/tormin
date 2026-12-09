# ADR-010 — Scope: client-only MVP; deferred subsystems

Date: 2026-11-17. Status: accepted (amended 2026-12-09).
Context: a first implementation proves protocol fidelity fastest when it
stays client-only; subsystems beyond the core path add surface before the
core has live evidence.
Decision: ship a client-only MVP; record the rest as documented gaps.
In scope: directory bootstrap, channels, ntor/ntor-v3 circuits (3 hops),
streams, RESOLVE, SOCKS5.
Deferred (documented gaps with spec refs): link/circuit padding (incl.
link 5), congestion control, guard persistence & vanguards, authenticated
directory transport (HTTPS/diffs), ExtORPort, control
port, HTTP CONNECT front-end. Each deferral is a tracked item in
docs/COMPLIANCE.md section 4 (and, historically, in the archived
development journal under docs/decisions/archive/).
Amendment (2026-12-09): "onion services" left the deferred list on
2026-11-18 - the v3 client side is implemented end to end (ADR-012);
the remaining onion gaps (AUTH-restricted introductions, service side)
stay deferred under that ADR's recorded extensions.
Security note: no guard state means every process run samples fresh
guards — fine for a client PoC, NOT recommended for production use.
Links: docs/COMPLIANCE.md (section 4, open items),
docs/decisions/ADR-012-onion-v3-client.md (the deferred onion services
item, implemented), docs/decisions/archive/STATUS-2026-11-development-journal.md
(historical roadmap).
