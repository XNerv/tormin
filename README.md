# tormin — a minimal Tor client in C99

A compact client implementation of the Tor protocol, following the official
specification (https://spec.torproject.org/). Windows x64, MSVC, OpenSSL 3.2.
Capabilities: directory bootstrap (consensus + microdescriptors,
signature-verified), TLS1.3 channels with the in-protocol handshake, circuits
via ntor-v3 with EXTEND2, streams (BEGIN/CONNECTED/DATA/END), RESOLVE, a
SOCKS5 front-end, and a three-hop path (guard/middle/exit) validated against
the real network.

## Build & test

    scripts\build.cmd                 :: VS env + CMake/Ninja (Debug x64)
    ctest -L unit                     :: unit scenarios (no network)
    ctest -L integ                    :: mocknet end-to-end (localhost mesh)
    scripts\run_live.ps1              :: live network scenario (needs internet)
    scripts\ci.ps1                    :: build + unit + integ + static gates

## Troubleshooting

If an incremental build prints "ninja: no work to do" yet you changed a
header, the dependency cache lied (observed with this toolchain): delete
build/CMakeFiles and run scripts\build.cmd again. Symptom otherwise:
mixed-ABI binaries that crash with CRT heap-corruption reports.

## Use

    build\tormin.exe --socks 127.0.0.1:9150      :: serve SOCKS5 (curl -x, apps)
    build\tormin.exe --fetch http://example.com/ :: one-shot GET through Tor
    build\tormin.exe --resolve example.com       :: resolve via the exit
    build\tormin.exe --build-only                :: circuit only, then wait
    Flags: --timeout MS, --trace cells|wire, -q, -v

## Layout

    include/tormin/   public headers (Doxygen-documented)
    src/              implementation (docs/spec-map.md maps modules to spec)
    tests/            BDD scenarios: unit/, integ/, live/, fixtures/
    tools/            generators and diagnostics (never compiled in)
    docs/             spec map, decision records (ADRs), doxygen config
    third_party/      vendored OpenSSL 3.2 (libs + generated headers)

## Documentation

    docs/spec-map.md                     module <-> specification anchors
    docs/decisions/index.md              ADR-001..010 (protocol corner cases)
    doxygen docs/doxygen/Doxyfile        -> docs/api/html/

## Security model & known limits

Trust comes from signed directory documents, not TLS chains (the same model
Tor itself uses): consensus signature quorum, microdescriptor digest
binding, and the CERTS identity -> signing -> TLS-cert binding (expiry
checked). Single circuit per process; guards are resampled every run (no
guard state yet); onion services are PHASE A only (v3 address, blinding, HSDir
lookup and descriptor fetch - no descriptor decryption yet), and there is no
padding, congestion control or control port. See docs/decisions/ADR-010-scope.md.
