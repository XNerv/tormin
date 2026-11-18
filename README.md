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

    include/tormin/tormin.h   THE public API (one header; opaque types only)
    src/internal/tormin/      private headers (wire formats, crypto, dirs)
    src/                      protocol + directory implementation
    src/app/                  public API implementation and the CLI
    tests/                    BDD scenarios: unit/, integ/, live/, fixtures/
    tools/                    generators and diagnostics (never compiled in)
    docs/                     spec map, ADRs, doxygen, coding style
    docs/torspec/             read-only vendored torspec clone
    third_party/              vendored OpenSSL 3.2 (libs + generated headers)

## API (see include/tormin/tormin.h for the full contract)

    tormin_init(); tormin *t = tormin_new();
    tormin_bootstrap(t, 120000);            // signed directory documents
    tormin_build_circuit(t, 80, 90000);     // guard/middle/exit
    tormin_stream *s = tormin_connect(t, "example.com", 80, 30000);
    tormin_stream_write(s, req, n, &w, 20000); tormin_stream_read(s, b, 4096, &r, 25000);
    tormin_resolve(t, "example.com", ip, 16, 20000);      // exit-side lookups
    tormin_http_get(t, url, body, cap, &status, 30000);   // one-shot GET
    tormin_serve_socks(t, "127.0.0.1", 9150);             // SOCKS5 front-end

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
