# tormin — a minimal Tor client in C99

A compact client implementation of the Tor protocol, following the official
specification (https://spec.torproject.org/). Windows x64, MSVC, OpenSSL 3.2.
Capabilities today: directory bootstrap (consensus + microdescriptors,
signature-verified), TLS1.3 channels with the in-protocol handshake, circuits
via ntor-v3 with EXTEND2, streams (BEGIN/CONNECTED/DATA/END), RESOLVE, a
SOCKS5 front-end, and a three-hop path (guard/middle/exit) validated against
the real network.

## Build & test

    scriptsuild.cmd                 :: VS env + CMake/Ninja (Debug x64)
    ctest -L unit                     :: unit scenarios (no network)
    ctest -L integ                    :: mocknet end-to-end (localhost mesh)
    scriptsun_live.ps1              :: live network scenario (needs internet)
    scriptsci.ps1                    :: build + unit + integ + static gates

## Use

    build	ormin.exe --socks 127.0.0.1:9150      :: serve SOCKS5 (curl -x, apps)
    build	ormin.exe --fetch http://example.com/ :: one-shot GET through Tor
    build	ormin.exe --resolve example.com        :: resolve via the exit
    build	ormin.exe --build-only                 :: circuit only, then wait
    Flags: --timeout MS, --trace cells|wire, -q, -v

## Layout

    include/tormin/   public headers (Doxygen-documented)
    src/              implementation (see docs/spec-map.md for the module map)
    tests/            BDD scenarios: unit/, integ/, live/, fixtures/
    tools/            auxiliary generators and diagnostics (not compiled in)
    docs/             spec map, ADRs, doxygen config
    third_party/      vendored OpenSSL 3.2 (libs + generated headers)

## Documentation

    docs/spec-map.md            module ↔ specification anchors
    docs/decisions/             ADRs (protocol corner cases with citations)
    doxygen docs/doxygen/Doxyfile   → docs/api/html/

## Security model & known limits

Trust comes from signed directory documents, not TLS chains (like Tor
itself): consensus signatures, microdescriptor digest binding, and the
CERTS identity→signing→TLS-cert binding. Single circuit per process, guard
rotation every run (no guard state yet), no onion services, padding,
congestion control, or control port. See docs/decisions/ADR-010-scope.md.
