# tormin — software architecture and execution analysis

## Scope and evidence

This document is a static, source-level architectural analysis of the current first-party C99 implementation. It covers the public API, protocol core, CLI, reference backends, build-time selection, tests, mocknet and fuzzing. Vendored OpenSSL and torspec sources are external dependencies, not re-analyzed component by component.

Evidence labels used here and in `components.md`:

- **V — verified:** control flow, declaration, ownership rule, or build rule is present in source.
- **I — inferred:** a consequence is drawn from source but was not runtime-tested.
- **U — undocumented/unknown:** not established by this static pass.

No application source was modified. No fresh configure, compile, live Tor network test, or backend runtime test was performed. The detailed evidence reports are in `../reports/protocol-execution.md`, `../reports/cli-backends-tests.md`, and `../reports/build-inventory.md`.

## 1. Architectural summary

`tormin` is a synchronous Tor client library with a small public C facade and a pure-C99 protocol core. The core does not include Winsock, POSIX socket, filesystem, clock, or OpenSSL headers directly. Those operations cross five backend tables: **transport, clock, store, crypto, and TLS**. The CLI and tests link a separate set of reference backend objects; embedders can provide their own tables.

```text
CLI / embedder / local SOCKS consumer
                 |
       public facade (tormin.c)
                 |
       protocol core (static tormin library)
       directory / path / tor / rend / socks modules
                 |
       transport + clock + store + crypto + TLS vtables
                 |
       reference backends / OS / OpenSSL / Tor network
```

The project is C-only (`project(tormin C)`); no first-party C++ source or C++ target was found. The main product targets are a static `tormin` library, an object library of selected backends, a static backend archive, and optionally `tormin-cli`. There is no project-declared shared library; OpenSSL DLLs are external runtime files copied/installed by the Windows vendored provider when present.

## 2. Initialization and regular startup

1. **Register backends — V.** `tormin_set_interfaces` rejects a NULL bundle or any NULL transport/clock/store/crypto/TLS subtable pointer, then stores the caller's pointer without copying it. It does not validate individual callback members and does not lock. The bundle and tables must remain alive while used. A later complete bundle can replace the earlier one.
2. **Initialize transport — V.** `tormin_init` calls only `tm_net_init`, which invokes `transport->init` or returns `-1` if no transport is registered. It does not initialize a crypto provider. Network connect/listen paths also initialize transport lazily.
3. **Allocate client — V.** `tormin_new` allocates the public object and calls `tm_client_new`. The regular client zero-allocates its state, borrows the embedded bootstrap, sets `next_sid=1`, and attempts `tm_tls_client_ctx`. A NULL TLS context does not make this constructor fail; a later circuit open needs a usable context (**I** for the resulting failure mode).
4. **Bootstrap — V.** `tormin_bootstrap` is idempotent through `client->booted`. It calls `tm_boot_init` and `tm_boot_load_consensus`, setting `booted=1` only after both succeed.
5. **Build circuit — V.** `tormin_build_circuit` ensures bootstrap and calls `tm_client_build`. The builder selects guard/middle/exit candidates, fetches their microdescriptors, opens the guard channel, performs CREATE2 and two RELAY_EARLY EXTEND2 operations, and manages flow-control state.
6. **Open stream — V.** `tormin_connect` builds on demand if needed and calls `tm_stream_open`. The stream is allocated/linked, assigned a nonzero StreamID, sent BEGIN with `host:port` plus NUL, and pumped until CONNECTED, END, circuit failure, or timeout.
7. **Transfer data — V.** Reads drain the stream RX buffer first and pump as needed. Writes split payloads into chunks of at most 495 bytes and stall on an exhausted package window. RESOLVE uses a StreamID without allocating a regular `tm_stream` object.
8. **Release — V.** `tormin_stream_close` attempts END/REASON_MISC when applicable, ignores the send result, unlinks and frees the stream. `tormin_free` destroys the regular client and releases bootstrap only when `booted` is set. `tormin_cleanup` is a no-op; the CLI does not call it.

## 3. Directory bootstrap and trust data

### Authority keys

`tm_boot_init` reads cached `keysall_<i>.txt` views when overrides are absent, parses and merges keys by fingerprint, and returns early when the union has a strict majority of the eight built-in authorities (at least five). Otherwise `tm_authkeys_fetch` tries the built-in authorities, caches HTTP-200 bodies, parses/merges fresh keys, and requires a sufficient valid set. Override mode uses the configured test endpoints and a single-valid-key rule (**V**).

### Consensus

`fetch_parallel` is sequential despite its name: it makes authority rounds and then tries up to 24 fallback directories over HTTPS from a random offset. A qualifying response is HTTP 200 with a body longer than 2000 bytes. Without overrides, a cached consensus is considered only when its length exceeds 10000 bytes and it parses within `valid_after <= now < valid_until`. A fresh document is cached before parsing/validation; cache-write failure does not change the fetch result (**V**).

The parsed consensus borrows `boot->doc`; bootstrap owns the document. Signature verification counts verified rows and requires `valid_sigs * 2 > known`, with `known` capped at the built-in authority count and zero treated as one. Only then is `boot->loaded` set (**V**).

### Microdescriptors and policy

`tm_boot_fetch_mds` collects consensus `mdigest` values into function-local static scratch storage and calls `tm_microdesc_fetch`. Fetch can consult the byte-store cache, sorts and batches at most 64 digests, downloads concatenated documents, normalizes trailing LF, verifies SHA-256 against requested digests, and adopts matching documents into caller-provided `tm_microdesc` slots. Partial results remain caller-owned and must be freed individually (**V**).

The cache is only a seam over `tm_if->store->put/get`; it is not an in-core persistence policy. The reference store is filesystem-backed. The project documents no guard-state persistence.

## 4. Channel and circuit construction

`open_channel` performs nonblocking TCP connect with a 15-second connect budget, attaches a client TLS session, creates a channel with the expected Ed25519 identity, and pumps the link handshake with a 25-second setup budget. `cli->chan` is published only after `TM_CH_OPEN` (**V**).

The client channel path is:

```text
TM_CH_TLS
  -> TM_CH_VERSIONS_WAIT
  -> TM_CH_CERTS_WAIT
  -> TM_CH_CHALLENGE_WAIT
  -> TM_CH_NETINFO_WAIT
  -> TM_CH_OPEN
```

TLS, protocol, certificate, and socket failures enter `TM_CH_ERR`. The responder takes a different middle path from VERSIONS toward NETINFO. `tm_chan_send_cell` queues and opportunistically flushes; a zero return means queued, not necessarily written to the socket (**V**).

The builder samples up to 64 candidates per role (400 selection trials), fetches microdescriptors, requires ntor and Ed25519 material, applies exit policy when a port was requested, and retries path/channel/handshake failures up to 12 attempts. First-hop CREATE2 creation/send failure returns immediately (**V**).

The guard uses legacy ntor or ntor-v3 selected by `has_ed && !has_rsa_digest`. After the first hop is appended, the client sets `cli.up=1` and arms flow windows/counters; EXTEND2 through middle and exit then uses RELAY_EARLY/EXTENDED2. Consequently, **`up=1` does not by itself prove that all three hops are complete** (**V**). The public wrapper's separately computed deadline is unused; actual deadline checks are inside the builder and individual waits use their own constants (**V**).

Each ordinary hop owns copied Kf/Kb keys, two rolling AES-128-CTR streams, and four SHA-1 digest states. Outbound cells are stamped and sealed from the destination hop toward hop 1; inbound cells are peeled from hop 1 upward until a digest is recognized. Onion end-to-end cells have a separate SHA3-256/AES-256-CTR layer (**V**).

## 5. Regular streams, RESOLVE, HTTP and SOCKS

- **BEGIN/CONNECTED:** `tm_stream_open` optionally rejects a port using the exit policy summary for the public probe address `8.8.8.8`; otherwise it waits for CONNECTED. A failed open closes/frees the linked stream (**V**).
- **Relay dispatch:** DATA is buffered for known streams while state is below 2; CONNECTED sets state 1 and END sets state 2 with a reason. Unknown-stream DATA, TRUNCATED, DESTROY, and selected protocol violations can clear `up` (**V**).
- **Read:** drains RX first; returns bytes or EOF when appropriate, otherwise pumps and returns `-1` on pump failure/timeout. A zero-capacity read with buffered data can return `0` with `*n=0` (**V**).
- **Write:** uses at most 495-byte DATA chunks and circuit-level SENDME/window state. Partial progress is possible; state is not rechecked after a stall pump (**V**).
- **RESOLVE:** sends RELAY_RESOLVE with a NUL-terminated name, waits for the first matching RESOLVED, parses Type/Length/Value/TTL records, and requires the requested A or PTR answer kind (**V**).
- **HTTP convenience API:** sends HTTP/1.0 GET through a regular stream, retains a bounded response buffer, strips headers when present, and returns success only for a parsed 2xx status (**V**).
- **SOCKS:** the CLI can listen on a local endpoint and serve one connection at a time. CONNECT ensures a circuit; RESOLVE requires an already-up circuit in the internal helper. SOCKS-only main does not perform an initial bootstrap before binding (**V**).

## 6. Onion-service v3 pipeline

1. Public `tormin_onion_open` bootstraps with at least a 30-second bootstrap budget, allocates the public onion wrapper and `tm_hsclient`, and runs the internal pipeline. The client/bootstrap is borrowed by the returned rendezvous (**V**).
2. Address decoding accepts 56 base32 characters with optional exact lowercase `.onion`, checks version/checksum, and requires the backend torsion check. The normalized lowercase service ID is stored in the engine (**V**).
3. The outer pipeline allows three attempts and a default 60-second deadline; internal fetch deadlines can shorten it. `hs_fetch_anon` walks four fetch phases (current/paired SRV, current/alternate SRV, previous, next), derives blinded keys/subcredentials, and tries ranked candidates (**V**).
4. Each candidate uses a dedicated three-hop `is_dir` circuit ending at the HSDir, an empty BEGIN_DIR, CONNECTED wait, and HTTP GET `/tor/hs/3/<base64-blinded-key>` with `Accept-Encoding: identity`. Response collection stops at Content-Length, END, or deadline (**V**).
5. The outer descriptor is parsed and its certificate checked. **Static observation:** `tm_hs_desc_verify_sig` is called, but a nonzero result only logs a warning; execution continues to two-layer decryption, and successful decrypt sets `have_svc`. Thus this caller does not enforce a valid descriptor signature (**V**; see the observation table below).
6. Decryption opens layer 1, checks a nonzero length that is a multiple of 10000 and strips trailing NUL bytes, extracts layer 2, opens it, parses introduction points, and requires at least one. This is not full padding-content validation (**V**; `rend_intro.c:684-727`).
7. `hs_build_three` selects guard/middle/final relays with bans and fetches microdescriptors. RP construction saves final link material, onion key and consensus index. Its `timeout_ms` parameter is explicitly unused; individual waits use fixed constants (**V**).
8. `hs_establish_rp` chooses a Running/Valid/Stable, non-BadExit relay excluding prior/banned/service-intro candidates, builds the RP circuit, generates a fresh 20-byte cookie, sends ESTABLISH_RENDEZVOUS, and waits for RENDEZVOUS_ESTABLISHED (**V**).
9. `hs_introduce` resolves the introduction point, builds an introduction circuit, creates hs-ntor INTRODUCE1 with the RP cookie/link material, sends it, and checks INTRODUCE_ACK. It then destroys the introduction circuit, waits for RENDEZVOUS2 (clamped to 1..30 seconds), verifies hs-ntor AUTH, expands 128 bytes of Df/Db/Kf/Kb material, and arms end-to-end processing (**V**).
10. `tormin_onion_connect` converts timeout <= 0 to 60000 before calling the engine. The engine requires a joined RP and end-to-end keys, checks descriptor port ranges when present, registers the stream, sends BEGIN with empty address `:port` plus NUL to `nops+1`, and waits for CONNECTED (**V**).
11. Public read/write/close dispatch determines regular versus onion handles by pointer membership in `g_all_streams`, not by a public type tag (**V**). Onion pumping iterates up to four circuit slots and passes fully stripped unrecognized cells to the end-to-end layer when armed (**V**).

## 7. CLI execution and mode precedence

The actual `main` parser supports `--socks`, `--fetch`, `--resolve`, `--build-only`, `--timeout`, `--trace cells|wire`, `-q`, and `-v`. `--timeout` defaults to 120000 and accepts only unsigned decimal 0..600000. Unknown flags return 2 before initialization (**V**).

The dispatch order is significant:

1. If fetch or resolve was supplied, bootstrap once.
2. If fetch is non-NULL, run fetch; else if resolve is non-NULL, run resolve; else if build-only is set, run build-only.
3. If SOCKS was supplied, run SOCKS after the preceding branch.

Consequences verified in `main.c`:

- Fetch wins over resolve when both are supplied; resolve is skipped.
- Fetch/resolve win over build-only. Build-only+SOCKS never reaches SOCKS because build-only loops forever.
- A successful fetch/resolve can be followed by SOCKS; its result overwrites the previous `rc`.
- `--build-only` prints `circuit ready; Ctrl-C to exit` and sleeps forever; it never reaches `tormin_free`.
- Main never calls `tormin_cleanup`; on Windows the reference `WSAStartup` state remains for process lifetime.
- URL parsing accepts only exact lowercase `http://`; an explicit port followed by `/path` is rejected by the current parser. Exact lowercase `.onion` selects the onion branch.
- Clearnet fetch uses a 65536-byte buffer and requires a parsed 2xx status. Onion fetch read errors can break the receive loop without setting `err`, allowing output and `rc=0` with empty/partial content (**V**).
- SOCKS accept-error termination maps to serve/CLI success, while bind/allocation failure maps to failure. There is no SIGINT handler (**V**).

## 8. Ownership, global state, concurrency and shutdown

### Ownership

- `tm_bootstrap` owns `doc`, parsed `cons`, and authority `keys`; `cons.doc` borrows `doc`.
- `tm_client` borrows bootstrap and three consensus hop rows; owns TLS context, channel, circuit, three microdescriptors, stream list and flow/capture state.
- `tm_stream` owns its RX buffer and is linked into the client list; owner is borrowed.
- `tm_circuit`/`hopsec` own cipher and digest handles. `tm_chan` owns its TLS session and queues but not the underlying socket. TLS context/session wrappers borrow the socket as documented.
- `tm_hsclient` borrows bootstrap and owns TLS context, four `tm_oc` slots, service/plaintext/port data, optional HSDir identity table and stream registries.
- Store get payloads are freed after copying; store put inputs are borrowed. `tm_buf_free` securely zeros and frees its allocation (**V**).

### Global/static state and concurrency

Mutable process-wide state includes `tm_if`, log/trace settings, directory overrides, bootstrap scratch, onion fetch scoreboard/shared HSDir table and `g_all_streams`. These are not generally synchronized. Product protocol and CLI paths are synchronous on the calling thread and create no product worker threads (**V**). Because of process-wide registries/scratch, concurrent clients require external serialization (**I**).

The mocknet integration is the deliberate exception: it creates relay/directory/optional-HSDir/echo threads and a local SOCKS thread, with stop/ready flags and interlocked operations. This is test infrastructure, not the product runtime model (**V**). POSIX `Threads::Threads` in CMake is a link dependency, not proof of product threads (**V/I**).

### Shutdown

Normal regular teardown destroys the circuit, frees remaining streams without END, releases microdescriptors/TLS context/client, and releases bootstrap only when `booted` is set. Circuit destruction attempts DESTROY/NONE but leaves linked streams allocated. Onion close frees the engine/wrapper but not the borrowed client; engine teardown destroys every `tm_oc` and releases owned service/table/TLS resources while leaving shared table/bootstrap alone (**V**).

## 9. Tests, benchmarks and fuzzing

- **Unit tests:** 14 executables — three pure (`test_cell`, `test_util`, `test_policy`), nine crypto tests, and two reference tests (`test_channel`, `test_onion`). Pure tests define `TORMIN_TEST_NO_INTERFACES=1`; crypto tests use `tormin_test_backends` and `TORMIN_TEST_INTERFACES=tormin_interfaces_test`; reference tests link full reference backends.
- **API proof:** `api_proof` checks version printing, reference registration and transport init; it does not build a circuit or use the network.
- **Integration:** `it_mocknet` covers bootstrap/signature quorum, three-hop circuit, echo stream, RESOLVE (including IPv6-before-IPv4), exit-policy rejection and local SOCKS5 CONNECT. Its configuration does not enable HSDir.
- **Live:** `lt_live` and `lt_onion` are compiled when tests are enabled but registered with CTest only when `TORMIN_LIVE=ON`; timeout is 1200 seconds. Skips can return success, so a skipped run is not proof of live interoperability.
- **Fuzz:** six libFuzzer harnesses cover utility parsers, consensus, authority keys, Tor certificates, HSDir descriptors and microdescriptors. `tormin_fuzz` is separately instrumented and excludes reference backends. The Python runner manages corpora, budgets, logs, artifacts and reproduction commands.
- **Benchmarks:** no first-party benchmark target or benchmark suite was found in the scoped CMake/source inventory (**V**). `tools/smoke` and `tools/diag` are standalone diagnostic/probe programs, not product benchmarks.

## 10. Static observations relevant to execution (not a security audit)

These are source-level observations to preserve for follow-up, not a CERT/BARR-C conformance verdict and not runtime-confirmed failures.

| Observation | Evidence | Classification |
|---|---|---|
| Onion descriptor signature verification failure is logged but not enforced by the caller; decryption can still succeed. | `rend_client.c:2706-2724`, `rend.c:1277-1308` | **V** |
| Channel/TLS teardown frees sessions/queues but does not close the underlying transport socket; callers also do not close it on normal circuit teardown. Resource impact is inferred. | `channel.c:496-505`, `tls.c:219-228`, `client.c:456-478`, `rend_client.c:1020-1035` | **V** for calls; **I** for leak impact |
| Authority-key fetch failure can leave partial keys while public bootstrap does not clean them because `booted` remains false. Allocation impact is inferred. | `tormin.c:128-149`, `authcerts.c:457-483`, `bootstrap.c:38-42` | **V** for control flow; **I** for leak |
| Error propagation is uneven: selected microdescriptor fetch/circuit allocation results and several buffer/append/flush/digest results are ignored. | `build.c:282-344`, `client.c:145-164`, `circuit.c:82-85`, `channel.c:448-457` | **V** |
| Hop AES allocation failure after digest allocation can leave digest states outside the counted hop. | `circuit.c:63-95`, `circuit.c:122-152` | **V** for ownership path; **I** for runtime impact |
| Connect-poll error can close the handle in `tm_conn_connect_poll` and again in callers. Backend impact is not runtime-tested. | `net.c:112-126`, `build.c:78-81`, `dirhttp.c:175-178` | **V** for call sequence; **I** for impact |
| Public last-error strings are recorded only on selected failures; later successes do not clear them. | `tormin.c:82-100` | **V** |

Recommended follow-up tests are mock-backend tests that count transport closes on normal/failure teardown, inject authority-key and hop allocation failures, and verify the required behavior for invalid onion descriptor signatures. These were not run in this pass.

## 11. Diagram index

All Mermaid sources are in `../diagrams/`:

- `01-system-context` — C4 system context.
- `02-container-component` — executables, libraries and external dependencies.
- `03-module-dependencies` — compile/include, link and runtime relationships.
- `04-sequence-startup-stream` — public lifecycle and regular stream.
- `05-sequence-channel-circuit` — TLS/link negotiation and circuit construction.
- `06-sequence-directory-bootstrap` — keys, consensus and microdescriptors.
- `07-sequence-onion` — v3 onion pipeline.
- `08-data-flow` — sources, transformations, storage seam and outputs.
- `09-state-channel`, `09b-state-circuit`, `10-state-stream` — stateful components.
- `11-activity-regular`, `12-activity-onion` — workflows and decisions.
- `13-runtime` — OS process, threads, libraries, resources and services.
- `14-repository-structure`, `15-cmake-targets` — repository and build architecture.
- `16-sequence-error-shutdown` — error propagation and teardown.
- `17-activity-cli` — actual CLI mode precedence and infinite build-only path.

See `repository-and-cmake.md` for the complete target inventory and `components.md` for the component-by-component catalog.
