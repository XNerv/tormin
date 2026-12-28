# Component catalog

This catalog describes the first-party implementation, not the vendored OpenSSL or torspec trees. **V** means directly observed in C/CMake source; **I** means an inference from that source; **U** means not established by this static analysis. No application source was changed.

## 1. Public facade and opaque handles

- **Responsibility:** own the public `tormin`/`tormin_onion` wrappers, embedded bootstrap, last-error buffer, backend registration, and dispatch between regular and onion streams.
- **Files:** `sources/tormin/tormin.c`; public contract in `include/tormin/tormin.h`.
- **Public interfaces:** `tormin_set_interfaces`, `tormin_init`, `tormin_cleanup`, `tormin_new`, `tormin_free`, `tormin_bootstrap`, `tormin_build_circuit`, `tormin_connect`, stream read/write/close, resolve APIs, HTTP/SOCKS convenience APIs, and onion open/connect/close APIs.
- **Internal dependencies:** `tm_client`, `tm_bootstrap`, `tm_hsclient`, `tm_socks`, common net/util/proto headers.
- **External dependencies:** none directly. OS, clock, store, crypto, and TLS are reached only through the five borrowed backend tables.
- **Important functions:** `tormin_set_interfaces`, `tormin_init`, `tormin_new`, `tormin_bootstrap`, `tormin_build_circuit`, `tormin_connect`, `tormin_http_get`, `tormin_serve_socks`, `tormin_onion_open`.
- **Inputs/outputs:** caller-supplied backend tables and opaque handles; status, allocated handles, response bytes, DNS answers, and last-error text.
- **Execution relationships:** CLI and embedders enter here; it calls directory bootstrap, regular client/circuit builder, SOCKS, and onion engine. `tormin_free` releases the regular client and, when `booted` is set, bootstrap state. `tormin_cleanup` is a no-op (**V**).

## 2. Common protocol registry and utilities

- **Responsibility:** wire constants, bounded buffers, numeric/text parsers, encoding, time/logging helpers, and allocation wrappers.
- **Files:** `sources/tormin/protocol/common/proto.h`, `util.h`, `util.c`.
- **Interfaces:** internal `tm_*` constants and functions; `tm_buf`, `tm_port_range`, `tm_malloc`, `tm_calloc`, `tm_realloc`, `tm_buf_free`, parsers and codecs.
- **Dependencies:** C99 standard library and backend clock/logging state through `ifaces.h` where applicable.
- **Important functions:** `tm_buf_put/get/reserve`, `tm_parse_num`, `tm_parse_portlist`, `tm_b64_*`, `tm_hex_*`, `tm_now_ms`, `tm_mono_ms`, `tm_log`.
- **Inputs/outputs:** wire/document bytes, numeric text, growable buffers, log/trace settings.
- **Execution relationships:** used by nearly every protocol module. `tm_buf` owns its allocation; `tm_buf_free` zeroes and frees it (**V**).

## 3. Backend registry and socket seam

- **Responsibility:** provide the pure-C99 boundary between protocol code and OS transport.
- **Files:** `sources/tormin/protocol/common/ifaces.h`, `net.h`, `net.c`.
- **Interfaces:** global borrowed `tm_if`; `tm_sock`, `tm_conn`; nonblocking dial/poll, listen/accept, readable/send/recv/close, IPv4 and link-specifier helpers.
- **Dependencies:** public backend table in `tormin.h`; no OS header in the core.
- **Important functions:** `tm_net_init`, `tm_conn_connect_nb`, `tm_conn_connect_poll`, `tm_listen`, `tm_accept_nb`, `tm_sock_pending_data`, `tm_send_nb`, `tm_recv_nb`.
- **Inputs/outputs:** dotted IPv4, ports, socket handles, byte buffers, poll status.
- **Execution relationships:** directory HTTP, channel setup, SOCKS listener, and circuit pumps all use this seam. A dial is two-step; socket readiness is polled by the caller (**V**).

## 4. Cell and relay framing

- **Responsibility:** link-3/link-4 cell framing and relay-cell envelope coding.
- **Files:** `sources/tormin/protocol/tor-spec/cell.c/.h`, `relaymsg.c/.h`.
- **Interfaces:** `tm_cell`, cell read/write/free, relay encode/decode and padding helpers.
- **Dependencies:** common `proto.h`, `util.h`; crypto for relay digest/padding operations.
- **Important functions:** `tm_cell_write`, `tm_cell_read`, `tm_relay_encode`, `tm_relay_decode`.
- **Inputs/outputs:** command, CircID, StreamID, body bytes, padding and recognized/digest fields.
- **Execution relationships:** channel queues cells; circuit/client wraps and unwraps relay bodies. Cell body size is 509 bytes; relay payload is bounded by the header (**V**).

## 5. TLS wrapper and certificate verification

- **Responsibility:** adapt nonblocking backend TLS sessions and verify the Tor certificate chain against TLS DER and expected identity/expiry.
- **Files:** `sources/tormin/protocol/tor-spec/tls.c/.h`, `cert.c/.h`.
- **Interfaces:** opaque `tm_tlsctx`/`tm_tls`; handshake/state/read/write, peer DER, exporter, `tm_torcert_*` certificate parsing/verification.
- **Dependencies:** backend TLS vtable, common net/util, crypto hashes/RSA/Ed25519 operations.
- **Important functions:** `tm_tls_client_ctx`, `tm_tls_new`, `tm_tls_handshake`, `tm_tls_read/write`, `tm_tls_exporter`, `tm_torcert_parse`, `tm_torcert_verify`.
- **Inputs/outputs:** socket handles, SNI, plaintext/ciphertext through backend, DER certificates, keying material.
- **Execution relationships:** channel handshake and directory HTTPS use these wrappers. TLS chain verification is disabled in the reference client; Tor identity is established in protocol (**V**).

## 6. Cryptographic primitives and ntor handshake

- **Responsibility:** pure protocol wrappers for hashes, HMAC/HKDF, AES-CTR, X25519, Ed25519/RSA operations, and ntor/ntor-v3 handshake messages.
- **Files:** `sources/tormin/protocol/tor-spec/crypto.c/.h`, `ntor.c/.h`.
- **Interfaces:** internal crypto dispatch and ntor create/finish client/server functions.
- **Dependencies:** crypto backend vtable; common proto/util.
- **Important functions:** `tm_sha*`, `tm_hkdf*`, `tm_aes*`, `tm_x25519*`, `tm_ntor_client_create`, `tm_ntor_client_finish`, `tm_ntor3_client_create`, `tm_ntor3_client_finish`, `tm_ntor_server_handle`, `tm_ntor3_server_handle`.
- **Inputs/outputs:** keys, nonces, handshake cells, shared secrets and key blobs.
- **Execution relationships:** CERTS/consensus verification, circuit keys, CREATE2/CREATED2 and onion end-to-end setup. Randomness failure is fail-fast in the reference crypto backend (**V**).

## 7. Channel state machine

- **Responsibility:** own one TLS session, link handshake, cell queues, link version and channel fault state.
- **Files:** `sources/tormin/protocol/tor-spec/channel.c/.h`.
- **Interfaces:** `tm_chan_new_client/responder`, `tm_chan_pump`, `tm_chan_state`, `tm_chan_send_cell`, `tm_chan_next_cell`, `tm_chan_free`.
- **Dependencies:** TLS wrapper, cell framing, cert/crypto, common net/util/proto.
- **Important functions:** `tm_chan_pump`, `tm_netinfo_body`, `tm_chan_new_circid`.
- **Inputs/outputs:** TLS events, VERSIONS/CERTS/AUTH_CHALLENGE/NETINFO cells, queued cells and socket readiness.
- **Execution relationships:** `TM_CH_TLS -> TM_CH_VERSIONS_WAIT -> TM_CH_CERTS_WAIT -> TM_CH_CHALLENGE_WAIT -> TM_CH_NETINFO_WAIT -> TM_CH_OPEN` on the client path; failures enter `TM_CH_ERR` (**V**). The channel owns its TLS session but not the underlying socket (**V**).

## 8. Circuit and rolling relay protection

- **Responsibility:** represent onion layers, derive per-hop keys, wrap/unwrap relay cells, and maintain rolling AES/digest state.
- **Files:** `sources/tormin/protocol/tor-spec/circuit.c/.h`.
- **Interfaces:** `tm_circuit_new_client`, `tm_circuit_append_hop`, `tm_circuit_wrap`, `tm_circuit_unwrap_back[_ex]`, `tm_circuit_layer_forward`, relay-side helpers, free/digest functions.
- **Dependencies:** crypto, ntor constants, relay framing, common buffers.
- **Important functions:** `hop_from_keys`, `tm_circuit_wrap`, `tm_circuit_unwrap_back`, `tm_circuit_relay_recv_fwd`, `tm_circuit_relay_send_back`.
- **Inputs/outputs:** 92-byte ntor key blob, identity digest, 509-byte bodies, StreamID/command/payload.
- **Execution relationships:** build appends hops; client and onion engine seal and peel cells. Ordinary hops use AES-128-CTR and SHA-1 rolling chains; onion end-to-end uses its own SHA3-256/AES-256 layer (**V**).

## 9. Regular client, circuit builder, streams and RESOLVE

- **Responsibility:** select three hops, open the guard channel, perform CREATE2/EXTEND2, pump events, and manage regular streams and lookups.
- **Files:** `sources/tormin/protocol/tor-spec/build.c`, `client.c/.h`, `client_internal.h`.
- **Interfaces:** `tm_client_new/free`, `tm_client_build`, `tm_client_up`, `tm_client_destroy_circuit`, `tm_stream_open/read/write/eof/close`, `tm_client_resolve[_ptr]`.
- **Dependencies:** channel, circuit, ntor, TLS, path selection, directory bootstrap/microdescriptors, common net/proto.
- **Important functions:** `open_channel`, `tm_client_build`, `pump_once`, `wait_pred`, `send_relay`, `handle_relay_cell`, `next_stream_id`.
- **Inputs/outputs:** consensus rows, microdescriptors, host/port, timeout budgets, stream buffers and DNS answers.
- **Execution relationships:** `tormin_build_circuit -> tm_client_build`; `tormin_connect -> tm_stream_open`; reads/writes/RESOLVE pump on the calling thread. `tm_client` owns channel/circuit/streams and borrows bootstrap/hop rows (**V**).

## 10. Authority keys and signed consensus

- **Responsibility:** fetch/merge authority keys, parse consensus relay rows/signatures, and verify the validity/signature quorum.
- **Files:** `sources/tormin/protocol/dir-spec/authcerts.c/.h`, `consensus.c/.h`, `fallback_dirs.c`.
- **Interfaces:** `tm_authkeys_*`, `tm_consensus_*`, `tm_authority`, `tm_cons_relay`, built-in authority/fallback tables.
- **Dependencies:** directory HTTP/cache, tor-spec crypto, common parsers/buffers.
- **Important functions:** `tm_authkeys_fetch`, `tm_authkeys_parse`, `tm_consensus_parse`, `tm_consensus_verify`.
- **Inputs/outputs:** `/tor/keys/all`, `/tor/status-vote/current/consensus-microdesc`, fallback HTTPS documents, relay flags/ports/identities/signatures.
- **Execution relationships:** bootstrap uses these before path selection. A parsed consensus borrows its document; bootstrap owns that document (**V**).

## 11. Directory HTTP and document cache

- **Responsibility:** perform one-shot HTTP/1.0 and HTTPS GETs and forward named documents to/from the byte-store backend.
- **Files:** `sources/tormin/protocol/dir-spec/dirhttp.c/.h`, `cache.c/.h`.
- **Interfaces:** `tm_http_get`, `tm_https_get`, `tm_dir_set_overrides`, `tm_dir_get_overrides`, `tm_cache_put`, `tm_cache_get`.
- **Dependencies:** common net, tor-spec TLS, backend store/transport/clock.
- **Important functions:** request/response loops, header/status parsing, store dispatch.
- **Inputs/outputs:** IPv4 endpoint, port, URL/path, response body/status, named document bytes.
- **Execution relationships:** authority, consensus, microdescriptor and HSDir fetches use these functions. HTTP/HTTPS calls block the calling thread; cache is a backend seam, not an in-core persistence policy (**V**).

## 12. Bootstrap, microdescriptors and exit policy

- **Responsibility:** sequence cold start, fetch digest-bound microdescriptors, and apply compact exit-port policy.
- **Files:** `sources/tormin/protocol/dir-spec/bootstrap.c/.h`, `microdesc.c/.h`, `policy.c/.h`.
- **Interfaces:** `tm_boot_init`, `tm_boot_load_consensus`, `tm_boot_fetch_mds`, `tm_boot_fetch_one_md`, `tm_boot_free`, `tm_microdesc_*`, `tm_policy_*`.
- **Dependencies:** authority/consensus, HTTP/cache, tor-spec crypto, common parsers.
- **Important functions:** authority/fallback rounds, quorum gate, digest verification, batch sorting, policy matching.
- **Inputs/outputs:** cached/network documents, relay indices/digests, `tm_microdesc` slots, accept/reject ranges.
- **Execution relationships:** `tormin_bootstrap` calls init then consensus load; circuit construction fetches selected microdescriptors. Fetch batches contain at most 64 digests (**V**).

## 13. Path selection

- **Responsibility:** choose guard/middle/exit candidates using consensus flags, bandwidth weights, bans and /16 collision retries.
- **Files:** `sources/tormin/protocol/path-spec/pathsel.c/.h`.
- **Interfaces:** `tm_path_pick_one` and eligibility helpers; the builders repeat selection for each role.
- **Dependencies:** consensus/microdesc data structures and crypto randomness.
- **Important functions:** `eligible`, `pick_weighted`, `tm_path_pick_one`.
- **Inputs/outputs:** role, desired port, existing bans, consensus and microdescriptor tables; selected relay indices.
- **Execution relationships:** regular and onion three-hop builders call this module before channel creation (**V**).

## 14. Onion address, descriptor and key derivation

- **Responsibility:** encode/decode v3 onion addresses, derive blinded descriptor identities and periods, and parse/verify outer descriptor structures.
- **Files:** `sources/tormin/protocol/rend-spec/rend.c/.h`, `rend_e2e.h` (end-to-end declarations).
- **Interfaces:** `tm_hs_*` address/blinding/fetch-phase/descriptor helpers and end-to-end cell functions.
- **Dependencies:** bootstrap/consensus, dirhttp, tor-spec cert/crypto, common buffers.
- **Important functions:** address codec, `tm_hs_fetch_phase_ed`, descriptor parse/verify helpers.
- **Inputs/outputs:** base32 address, shared-random periods, blinded keys, descriptor bytes and certificate data.
- **Execution relationships:** onion engine uses these before anonymous descriptor retrieval (**V**).

## 15. Onion client engine, introduction and end-to-end layer

- **Responsibility:** run anonymous descriptor fetch, RP/introduction circuits, hs-ntor, rendezvous and end-to-end streams.
- **Files:** `sources/tormin/protocol/rend-spec/rend_client.c/.h`, `rend_intro.c`, `rend_e2e.h`.
- **Interfaces:** `tm_hsclient_new/open/free`, `tm_hsclient_connect`, `tm_hsstream_read/write/close`, stage/diagnostic functions.
- **Dependencies:** path selection, channel/circuit/client internals, directory fetch/cache, rend address/descriptor and crypto/TLS backends.
- **Important functions:** `hs_fetch_anon`, `hs_build_three`, `hs_establish_rp`, `hs_introduce`, `tm_hsclient_open`, end-to-end seal/open.
- **Inputs/outputs:** `.onion` address, descriptor documents, cookies/link blocks, service ports, stream bytes and stage/error messages.
- **Execution relationships:** public `tormin_onion_open` enters this engine; onion streams are dispatched by registry membership. The engine borrows bootstrap and owns its circuits/streams/TLS context (**V**).

## 16. SOCKS5 front-end

- **Responsibility:** accept local SOCKS5 connections, perform CONNECT/RESOLVE, and pump bytes between the local socket and Tor streams.
- **Files:** `sources/tormin/protocol/ext-spec/socks.c/.h`.
- **Interfaces:** `tm_socks_new/free`, `tm_socks_serve_once`, `tm_socks_handle`, `tm_socks_serve`.
- **Dependencies:** regular client, common net/util/proto, backend transport/clock.
- **Important functions:** handshake parser, `tm_socks_ensure_circuit`, `tm_socks_handle`, `tm_socks_serve_once`.
- **Inputs/outputs:** local IPv4 listener, SOCKS5 handshake, hostname/port, optimistic data and relayed bytes.
- **Execution relationships:** CLI `tormin_serve_socks` loops one accept at a time. It is synchronous and does not create a worker thread (**V**).

## 17. CLI and reference backends

- **CLI — files:** `sources/tormin-cli/main.c`.
  - **Responsibility/interfaces:** option parsing and mode dispatch for `--socks`, `--fetch`, `--resolve`, `--build-only`, `--timeout`, `--trace`, `-q`, `-v`.
  - **Dependencies:** public API and `tormin_interfaces_reference` only.
  - **Important functions:** `cli_num`, `url_split`, `main`.
  - **Inputs/outputs:** process arguments, stdout/stderr, response body/DNS result/status code.
  - **Execution relationships:** registration is attempted before `tormin_init`; fetch has precedence over resolve, which has precedence over build-only; SOCKS is a subsequent independent branch (**V**).
- **Transport/clock/store — files:** `backends/transport/{winsock,posix}.c`, `backends/clock/{win,posix}.c`, `backends/store/{fs,posix}.c`.
  - **Responsibility:** OS socket, monotonic/wall clock/sleep, and whole-file document storage.
  - **Interfaces:** the corresponding public backend vtables and `tormin_interfaces_reference` aggregate.
  - **Dependencies:** Winsock/Windows API or POSIX sockets/poll/filesystem/time APIs.
  - **Execution relationships:** selected by CMake; the protocol core never includes these OS headers directly (**V**).
- **OpenSSL crypto/TLS — files:** `backends/crypto/openssl.c`, `backends/tls/openssl.c`.
  - **Responsibility:** EVP/hash/HMAC/HKDF/AES/X25519/Ed25519/RSA operations and nonblocking OpenSSL TLS sessions.
  - **Dependencies:** OpenSSL 3.x and transport handles; reference TLS uses minimum TLS 1.2 and `SSL_VERIFY_NONE` for the client (**V**).
  - **Execution relationships:** all five backend tables are registered before backend-dependent calls; tables are borrowed, not copied.
- **Reference aggregates:** `backends/reference.c` (Windows) and `reference_posix.c` (POSIX) publish the selected table set.

## 18. Tests, mocknet, fuzzing and diagnostic tools

- **Unit/API/integration/live:** `tests/unit/`, `tests/api_proof/`, `tests/integ/`, `tests/live/`, `tests/support/`.
  - **Responsibility:** parser/crypto/channel/circuit/onion tests, public-header proof, localhost mocknet mesh, and opt-in real-network scenarios.
  - **Dependencies:** core library, selected reference/test backends, OpenSSL; mocknet additionally creates relay/directory/echo threads and uses synchronization primitives.
  - **Entry points:** `main` in `api_proof`, `T_MAIN` in `tests/test.h`, and scenario functions in integration/live sources.
  - **Execution relationships:** CTest labels are `unit`, `api`, `integ`, and optionally `live`; live executables are compiled with tests even when not registered (**V**).
- **Fuzz:** `tests/fuzz/` and `cmake/FuzzSupport.cmake`.
  - **Responsibility:** six libFuzzer parser harnesses with optional ASan/UBSan and a Python runner.
  - **Inputs/outputs:** parser inputs, corpora/dictionaries, logs, crash artifacts and `summary.json`.
  - **Execution relationships:** separate instrumented `tormin_fuzz` static library; no reference backend objects (**V**).
- **Diagnostic/smoke tools:** `tools/diag/`, `tools/smoke/`, `tools/gen_headers.pl`.
  - **Responsibility:** standalone diagnostics/probes and header generation; they are not declared as CMake product targets in the root build.
  - **Execution relationships:** invoke their own `main` functions or scripts directly; no runtime role in the normal client path (**V**).

## Cross-cutting state, ownership and concurrency

- **Global/process state:** `tm_if`, log/trace settings, directory overrides, bootstrap scratch, onion fetch scoreboard/shared HSDir table and `g_all_streams` registry (**V**). These are not generally synchronized; concurrent use requires external serialization (**I**).
- **Ownership:** bootstrap owns document/consensus/keys; client owns channel/circuit/microdescriptors/streams; channel owns TLS session but not socket; TLS/context and socket remain caller-owned as documented; store get payloads are freed after copying (**V**).
- **Concurrency:** product protocol and CLI are synchronous/single-threaded. The mocknet integration is the deliberate exception and creates worker threads (**V**). POSIX `Threads::Threads` is a link dependency, not evidence of product worker threads (**V/I**).
- **Error handling/logging:** selected failures set `tormin_last_error`; onion engine records stage and message. Many lower-level append/send/digest results are ignored, so error propagation is uneven (**V**). See `architecture.md` for the static observation list and validation boundary.
