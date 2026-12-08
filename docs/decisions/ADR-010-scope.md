# ADR-010 — Scope: client-only MVP; deferred subsystems

Status: accepted.
In scope: directory bootstrap, channels, ntor/ntor-v3 circuits (3 hops),
streams, RESOLVE, SOCKS5.
Deferred (documented gaps with spec refs): link/circuit padding (incl.
link 5), congestion control, guard persistence & vanguards, authenticated
directory transport (HTTPS/diffs), onion services, ExtORPort, control
port, HTTP CONNECT front-end. Each deferral is a tracked item in
docs/COMPLIANCE.md section 4 (and, historically, in the archived
development journal under docs/decisions/archive/).
Security note: no guard state means every process run samples fresh
guards — fine for a client PoC, NOT recommended for production use.
