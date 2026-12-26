# tormin — a minimal Tor client in C99

> **What this repository is.** tormin is an experiment in whether a fully
> local LLM can implement a complex, standardized protocol (Tor) from its
> written specification alone - no cloud model in the loop, only the
> torspec documents as the source of protocol truth. Every line of code,
> every test scenario, every ADR and every screen capture in here was
> produced by a model running on the author's own hardware:
>
> * Hardware: NVIDIA DGX Spark (Lenovo)
> * Model: Qwen3.8 Flash Next (NVFP4)
> * Serving recipe: [XNerv/qwen3.8-Flash-DGX](https://github.com/XNerv/qwen3.8-Flash-DGX)
>
> The evaluation artifacts of the experiment are the fidelity map
> (`docs/spec-map.md`, anchored to the vendored `docs/torspec/` clone), the
> decision records (`docs/decisions/`), the CI gates (`scripts/ci.ps1`)
> and the real-run evidence (`docs/RUNNING-PROOF.md`).

A compact client implementation of the Tor protocol, following the official
specification (https://spec.torproject.org/). Windows x64 MSVC and POSIX
backends, OpenSSL 3.x.
Capabilities: directory bootstrap (consensus + microdescriptors,
signature-verified), TLS 1.2+ channels with the in-protocol handshake, circuits
via ntor-v3 with EXTEND2, streams (BEGIN/CONNECTED/DATA/END), RESOLVE, a
SOCKS5 front-end, v3 onion services end to end (blinded HSDir fetch, two-layer
descriptor envelope, hs-ntor rendezvous) and three-hop paths (guard/middle/exit)
- all validated against the real network. The protocol core is pure C99 and OS-free:
network, disk, clock, crypto and TLS cross the public backend interfaces declared
in the header (ADR-013); platform reference backends ship with the CLI. See
`scripts/README.md` for profile paths and POSIX validation status.

## Build & test

    scripts\build.cmd                 :: VS env + CMake/Ninja (Debug x64)
    ctest --test-dir build\windows-x64-msvc-debug\projects\ninja -L unit
                                     :: unit scenarios (no network)
    ctest --test-dir build\windows-x64-msvc-debug\projects\ninja -L integ
                                     :: mocknet end-to-end (localhost mesh)
    scripts\run_live.ps1              :: live network scenario (needs internet;
                                         -Scenario live|onion -BuildDir <dir>)
    scripts\ci.ps1                    :: build + unit + integ + static gates
                                         (live only when built with
                                         -DTORMIN_LIVE=ON and the network is
                                         reachable; otherwise LIVE SKIPPED)

## Troubleshooting

If an incremental build prints "ninja: no work to do" yet you changed a
header, the dependency cache lied (observed with this toolchain): delete
build\windows-x64-msvc-debug\projects\ninja\CMakeFiles and run
scripts\build.cmd again. Symptom otherwise:
mixed-ABI binaries that crash with CRT heap-corruption reports.

## Use

    build\windows-x64-msvc-debug\projects\ninja\tormin-cli.exe --socks 127.0.0.1:9150
                                     :: serve SOCKS5 (curl -x, apps)
    build\windows-x64-msvc-debug\projects\ninja\tormin-cli.exe --fetch http://example.com/
                                     :: one-shot GET through Tor
    build\windows-x64-msvc-debug\projects\ninja\tormin-cli.exe --fetch http://<name>.onion/
                                     :: same, via the v3 onion client (ADR-012)
    build\windows-x64-msvc-debug\projects\ninja\tormin-cli.exe --resolve example.com
                                     :: resolve via the exit
    build\windows-x64-msvc-debug\projects\ninja\tormin-cli.exe --build-only
                                     :: bootstrap + circuit, then idle
    Flags: --timeout MS, --trace cells|wire, -q, -v
    (*.onion hosts in --fetch go through the tormin_onion_* machinery; the
     API below is the same surface the CLI drives.)

## Layout

    CMakePresets.json         canonical build profiles
    cmake/                    CMake modules and project build entry point
    include/tormin/tormin.h   THE public API (one header; interfaces in section 2)
    sources/tormin/
      tormin.c                public API implementation (the facade)
      protocol/               Tor protocol implementation, pure C99 (its README explains)
        common/               cross-book: wire-constant registry (proto.h), util, net
        tor-spec/             tor-spec book: cells, channels/TLS, crypto, ntor,
                              circuits, streams (headers beside each module)
        dir-spec/             dir-spec book: certs, consensus, microdescs, dirhttp,
                              bootstrap, cache, fallback dirs, exit policy
        path-spec/            path-spec (+guard-spec) book: path/guard selection
        rend-spec/            rend-spec book: v3 onion services
        ext-spec/             loose docs (socks-extensions, http-connect): SOCKS5
    sources/tormin-cli/       the command-line program (public header only)
    tests/                    BDD scenarios: unit/, integ/, live/, api_proof/,
                              fixtures/, support/
    tools/                    generators and diagnostics (never compiled in)
    docs/                     spec map, ADRs, doxygen, coding style
    docs/torspec/             read-only vendored torspec clone
    third_party/              vendored OpenSSL 3.2 (libs + generated headers)

## API (see include/tormin/tormin.h for the full contract)

    tormin_set_interfaces(&tormin_interfaces_reference);  // required; link the backends
    tormin_init(); tormin *t = tormin_new();
    tormin_bootstrap(t, 120000);            // signed directory documents
    tormin_build_circuit(t, 80, 90000);     // guard/middle/exit
    tormin_stream *s = tormin_connect(t, "example.com", 80, 30000);
    tormin_stream_write(s, req, n, &w, 20000); tormin_stream_read(s, b, 4096, &r, 25000);
    tormin_resolve(t, "example.com", ip, 16, 20000);      // exit-side lookups
    tormin_http_get(t, url, body, cap, &status, 30000);   // one-shot GET (clearnet hosts)
    tormin_serve_socks(t, "127.0.0.1", 9150);             // SOCKS5 front-end

    // v3 onion services (client side, end to end - ADR-012):
    tormin_onion *o = tormin_onion_open(t, "<56 chars>.onion", 90000);
                                                        // fetch+decrypt descriptor,
                                                        // hs-ntor intro, rendezvous
    tormin_stream *os = tormin_onion_connect(o, 80, 30000); // stream into the service
    tormin_onion_service_id(o);                           // canonical .onion name
    tormin_onion_close(o);

## Documentation

    docs/CODING_STYLE.md                 style rules and their enforcement
    docs/DESIGN.md                       architecture overview and canonical flow
    docs/spec-map.md                     module <-> specification anchors
    docs/GLOSSARY.md                     every abbreviation, spec term vs local
    docs/decisions/index.md              ADR-001..017 (protocol corner cases
                                         and repository decisions)
    docs/RUNNING-PROOF.md                proof of operation: dated screen captures
                                         (caveats and earlier CLI exit status noted
                                         inside)
    docs/COMPLIANCE.md                   BARR-C:2018 + CERT C profile, gates,
                                         accepted deviations and open gaps
    docs/doxygen/Doxyfile                Doxygen configuration for the API reference

## Security model & known limits

Trust comes from signed directory documents, not TLS chains (the same model
Tor itself uses): consensus signature quorum, microdescriptor digest
binding, and the CERTS identity -> signing -> TLS-cert binding (expiry
checked). One client instance drives one circuit for regular streams (onion
attempts build their own circuits); guards are resampled every run (no
guard state yet); onion services run the client side end to end (ADR-012;
AUTH-restricted introductions are a recorded extension, not implemented). No
padding, congestion control or control port (ADR-010). Known gaps and open
compliance items are recorded in docs/COMPLIANCE.md.

## License

BSD 3-Clause (see LICENSE). Vendored OpenSSL 3.2 keeps its own license under
third_party/; the docs/torspec/ clone is read-only reference material under its
upstream terms.
