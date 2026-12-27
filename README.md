# tormin — a minimal Tor client in C99

`tormin` is a Tor client implementation in C99, built from the public Tor specifications. The protocol core does not depend directly on the operating system: networking, clocks, storage, cryptography, and TLS are accessed through backend interfaces declared in [`include/tormin/tormin.h`](include/tormin/tormin.h).

## Overview

The project provides a compact Tor client with:

- directory bootstrap using authority certificates, a signed consensus, and microdescriptors;
- TLS 1.2/1.3 channels and the in-protocol handshake;
- three-hop circuits using ntor-v3 and EXTEND2;
- streams using BEGIN/CONNECTED/DATA/END and RESOLVE;
- a SOCKS5 front-end;
- end-to-end v3 onion clients, including descriptor fetch, a two-layer envelope, hs-ntor, and rendezvous;
- reference backends for Windows and POSIX using OpenSSL 3.x.

This is a client, not a relay or an onion-service host. Reference specifications are in [`docs/torspec/`](docs/torspec/), and project decisions are recorded in [`docs/decisions/`](docs/decisions/).

## Architecture

The public facade connects the API to the protocol core. All five backend tables are required; the core does not call Winsock, POSIX, or OpenSSL directly.

```text
CLI or embedder
        |
Public facade (sources/tormin/tormin.c)
        |
Tor protocol core (C99)
        |
  +-------+-------+-------+-------+-------+
  |       |       |       |       |       |
transport clock store crypto tls
  \_______|_______|_______|_______|_______/
                  |
       Reference backends / OS / OpenSSL
```

Register the interfaces before making backend-dependent calls:

```c
tormin_set_interfaces(&tormin_interfaces_reference);
tormin_init();
```

The tables are `transport`, `clock`, `store`, `crypto`, and `tls`. They must remain valid while the client is in use. The library is synchronous and does not create threads.

### Core modules

| Directory | Responsibility |
|---|---|
| `sources/tormin/protocol/common/` | wire constants, utilities, and networking helpers |
| `sources/tormin/protocol/tor-spec/` | cells, relay messages, channels/TLS, certificates, ntor, circuits, and client logic |
| `sources/tormin/protocol/dir-spec/` | authority certificates, consensus, microdescriptors, directory HTTP, bootstrap, cache, and exit policy |
| `sources/tormin/protocol/path-spec/` | path and guard selection |
| `sources/tormin/protocol/rend-spec/` | v3 onion addresses, descriptors, introduction, and rendezvous |
| `sources/tormin/protocol/ext-spec/` | SOCKS5 and related extensions |
| `sources/tormin-cli/backends/` | reference transport, clock, store, crypto, and TLS implementations |

The module-to-specification map is in [`docs/spec-map.md`](docs/spec-map.md); the design overview is in [`docs/DESIGN.md`](docs/DESIGN.md).

## Operation

### Directory bootstrap

```text
API or CLI
   |
   ├── GET /tor/keys/all
   |      └── authority certificates and signature verification
   |
   ├── GET /tor/status-vote/current/consensus-microdesc
   |      └── signature quorum and validity window
   |
   ├── GET /tor/micro/d/<b64>-... (batches of up to 64)
   |      └── SHA-256 digest and exit policy
   |
   └── guard/middle/exit selection
```

Trust is based on signed directory documents, not on a TLS chain. The consensus is checked by signature quorum, microdescriptors are bound by digest, and the CERTS chain links identity, signing key, and TLS certificate with expiry checks.

### Circuits and streams

```text
TCP → TLS 1.2/1.3 → VERSIONS → CERTS
   → CREATE2 (ntor-v3) → hop 1 keys
   → RELAY_EARLY EXTEND2 ×2 → 3-hop circuit
   → BEGIN("addr:port NUL") → CONNECTED
   → DATA (windows + SENDME v1) → END
```

The first channel goes to a guard. Later hops are reached through EXTEND2, never through direct CREATE2 to non-guards. RESOLVE is performed by the exit.

### Onion services v3

```text
dedicated BEGIN_DIR circuit
  → descriptor fetch
  → two-layer envelope decryption
  → introduction circuit
  → RENDEZVOUS → hs-ntor
  → end-to-end stream → HTTP page
```

The implementation covers the client side. AUTH-restricted introductions are a recorded extension and are not implemented.

## Build and profiles

Canonical profiles are defined in [`CMakePresets.json`](CMakePresets.json). Generated files stay under `build/<profile>/projects/<generator>`, and installed artifacts stay under `build/<profile>/artifact/<generator>`.

| Profile | Purpose |
|---|---|
| `windows-x64-msvc-debug` | MSVC x64 Debug with Ninja |
| `windows-x64-msvc-audit` | Strict diagnostics and `/WX` |
| `windows-x64-msvc-vs2022-debug` | Visual Studio 2022 generator |

On Windows, from a Developer Command Prompt:

```bat
scripts\build.cmd
scripts\build_audit.cmd
```

Equivalent preset commands:

```bat
cmake --preset windows-x64-msvc-debug
cmake --build --preset windows-x64-msvc-debug
cmake --install build/windows-x64-msvc-debug/projects/ninja --config Debug
```

To generate the Visual Studio solution:

```bat
cmake --preset windows-x64-msvc-vs2022-debug
cmake --build --preset windows-x64-msvc-vs2022-debug
```

The solution will be `build/windows-x64-msvc-vs2022-debug/projects/vs2022/tormin.sln`.

On POSIX, `transport`, `clock`, and `store` use the `posix` implementations; crypto and TLS use system OpenSSL by default. Validation details are in [`scripts/README.md`](scripts/README.md).

## CLI usage

Run from the repository root:

```bat
build\windows-x64-msvc-debug\projects\ninja\tormin-cli.exe --socks 127.0.0.1:9150
build\windows-x64-msvc-debug\projects\ninja\tormin-cli.exe --fetch http://example.com/
build\windows-x64-msvc-debug\projects\ninja\tormin-cli.exe --fetch http://<name>.onion/
build\windows-x64-msvc-debug\projects\ninja\tormin-cli.exe --resolve example.com
build\windows-x64-msvc-debug\projects\ninja\tormin-cli.exe --build-only
```

Options:

```text
--socks IP:PORT     serve SOCKS5 (default 127.0.0.1:9150)
--fetch URL         HTTP GET through Tor; .onion URLs use the v3 client
--resolve HOST      resolve IPv4 through the exit
--build-only        bootstrap and build a circuit, then stay alive
--timeout MS        global timeout (default 120000 ms)
--trace cells|wire  protocol tracing to stderr
-q / -v             quiet / verbose
```

Example SOCKS5 consumer:

```sh
curl -x socks5h://127.0.0.1:9150 http://example.com/
```

## Public API

The complete contract is in [`include/tormin/tormin.h`](include/tormin/tormin.h). Handles are opaque; each regular client uses one circuit, and each onion attempt builds its own circuit.

```c
tormin_set_interfaces(&tormin_interfaces_reference);
tormin_init();

tormin *client = tormin_new();
if (!client)
    return 1;

if (tormin_bootstrap(client, 120000) != 0 ||
    tormin_build_circuit(client, 80, 90000) != 0)
{
    fprintf(stderr, "%s\n", tormin_last_error(client));
    tormin_free(client);
    return 1;
}

tormin_stream *stream =
    tormin_connect(client, "example.com", 80, 30000);
/* use tormin_stream_write/read; then: */
tormin_stream_close(stream);
tormin_free(client);
tormin_cleanup();
```

For v3 onion services, use `tormin_onion_open`, `tormin_onion_connect`, `tormin_onion_service_id`, and `tormin_onion_close`.

## Tests

| Layer | Command | Network |
|---|---|---|
| Unit | `ctest --test-dir build/windows-x64-msvc-debug/projects/ninja -L unit --output-on-failure` | no |
| Mocknet | `ctest --test-dir build/windows-x64-msvc-debug/projects/ninja -L integ --output-on-failure` | localhost |
| API proof | `ctest --test-dir build/windows-x64-msvc-debug/projects/ninja -R ^api_proof$ --output-on-failure` | no |
| Strict audit | `scripts\build_audit.cmd` | no |
| Live | `scripts\run_live.ps1 -Scenario live -BuildDir <live-build-directory>` | real Tor |
| Onion live | `scripts\run_live.ps1 -Scenario onion -BuildDir <live-build-directory>` | real Tor |

Live tests require a profile with `TORMIN_LIVE=ON` and network access. They are not enabled in the default development profile. Fuzz and ASan/UBSan harnesses are optional: use `TORMIN_BUILD_FUZZ=ON` and `TORMIN_FUZZ_SANITIZE=ON` with Clang and libFuzzer. The CI workflow is [`.github/workflows/clang-sanitize-fuzz.yml`](.github/workflows/clang-sanitize-fuzz.yml).

## Security and limitations

- Client only: no relay or onion-service hosting.
- One regular circuit per client; onion attempts build their own circuits.
- No guard persistence, link/circuit padding, congestion control, control port, HTTP CONNECT front-end, or PoW defenses.
- The trust model uses signed directory documents; see [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md) for accepted deviations and current open items.

## Repository layout

| Path | Contents |
|---|---|
| `CMakePresets.json`, `cmake/` | build profiles and modules |
| `include/tormin/tormin.h` | sole public API and backend interfaces |
| `sources/tormin/` | public facade and protocol core |
| `sources/tormin-cli/` | CLI and reference backends |
| `tests/` | unit, mocknet, live, API proof, fuzz, and fixtures |
| `docs/` | design, spec map, ADRs, compliance, and evidence |
| `docs/torspec/` | read-only vendored specifications |
| `third_party/` | vendored OpenSSL 3.2 on Windows |

## Further documentation

- [`docs/DESIGN.md`](docs/DESIGN.md) — architecture and canonical flow.
- [`docs/spec-map.md`](docs/spec-map.md) — modules and specification anchors.
- [`docs/decisions/`](docs/decisions/) — protocol and repository ADRs.
- [`docs/RUNNING-PROOF.md`](docs/RUNNING-PROOF.md) — run evidence and captures.
- [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md) — BARR-C/CERT, gates, and limits.
- [`scripts/README.md`](scripts/README.md) — profiles, commands, and portability status.
- [`docs/doxygen/Doxyfile`](docs/doxygen/Doxyfile) — API reference configuration.

## Experiment context

The repository also documents an experiment in implementing a complex protocol from specifications without a cloud model in the loop. Recorded hardware: NVIDIA DGX Spark (Lenovo). Recorded model: Qwen3.8 Flash Next (NVFP4). Serving recipe: [XNerv/qwen3.8-Flash-DGX](https://github.com/XNerv/qwen3.8-Flash-DGX).

## License

BSD 3-Clause; see [`LICENSE`](LICENSE). Vendored OpenSSL retains its own license under `third_party/`, and the `docs/torspec/` clone remains under its upstream terms.
