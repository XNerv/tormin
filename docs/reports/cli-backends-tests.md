# CLI, backends, and tests — source analysis (partial findings)

Assignment: tree `tree-651ec14fea38687b`; tasks `repo-map`, `execution-path`.

Verification basis: current source only. No application source was edited and no fresh build/runtime execution was performed. “Verified” below means the cited control flow or declaration exists in the current source; documentation-only claims are identified separately.

## 1. Entry points and interface registration

- CLI entry point: `sources/tormin-cli/main.c:161-395` (`main`). Parsing is at `main.c:167-210`, dispatch at `main.c:227-392`, and normal cleanup at `main.c:393-394`.
- Public API declarations are in `include/tormin/tormin.h:113-495`; implementation is in `sources/tormin/tormin.c:40-520`. The API covers lifecycle/logging, client/circuit operations, streams, forward/reverse resolution, HTTP GET, SOCKS serving, onion open/connect/close/service-id, and last-error reporting.
- Section 2 defines five required tables: transport, clock, store, crypto, and TLS (`include/tormin/tormin.h:497-1176`). Transport has 10 callbacks (`init`, `dial`, `dial_poll`, `listen`, `accept`, `readable`, `send`, `recv`, `close`, `native`); clock has `now_ms`, `wall_ms`, `sleep_ms`; store has `put`, `get`, `set_dir`; crypto has 25 callbacks; TLS has 12 callbacks.
- `tm_if` is a global pointer (`sources/tormin/tormin.c:40`). `tormin_set_interfaces` rejects a NULL bundle or any NULL table pointer and stores the caller's pointer (`tormin.c:42-50`). It does not validate individual callback pointers or lock. A later complete bundle replaces the previous one (`include/tormin/tormin.h:1178-1187`).
- `tormin_init` dispatches only to `tm_if->transport->init`, returning -1 if no transport is registered (`tormin.c:52-56`; `sources/tormin/protocol/common/net.c:19-31`). `tormin_cleanup` is a no-op (`tormin.c:58-62`).
- Test entry points use `T_MAIN` (`tests/test.h:290-322`). By default it registers `tormin_interfaces_reference`; `TORMIN_TEST_INTERFACES` can select another bundle and `TORMIN_TEST_NO_INTERFACES` disables registration. Registration failure returns 2. Test failure returns 1; a skip alone returns 0 (`tests/test.h:202-227`).

## 2. Exact CLI modes and parsing

Usage text is at `sources/tormin-cli/main.c:130-144`; the parser is at `main.c:167-210`.

| Option | Source-verified behavior |
|---|---|
| `--socks IP:PORT` | Selects SOCKS serving. A bare `--socks` uses `127.0.0.1:9150`; with no mode flags at all, the same default is selected (`main.c:169-170`, `main.c:211-212`). |
| `--fetch URL` | Selects clearnet HTTP or onion fetch. A missing value becomes NULL rather than a parse error (`main.c:171-172`). |
| `--resolve HOST` | Selects IPv4 resolution through the exit. A missing value becomes NULL (`main.c:173-174`). |
| `--build-only` | Builds a circuit and then sleeps forever (`main.c:175-176`, `main.c:349-359`). |
| `--timeout MS` | Default 120000; accepts unsigned decimal 0..600000 only. Missing/invalid values print `bad --timeout value` and return 2 (`main.c:177-187`). `cli_num` rejects signs, trailing characters, overflow, and values above max (`main.c:33-46`). |
| `--trace cells\|wire` | Accepts exactly `cells` or `wire`; invalid/missing values print usage and return 2 (`main.c:188-200`). Trace bits are ORed into `tm_trace`; log level is separate (`tormin.c:70-80`). |
| `-q` / `-v` | Set silent/debug logging respectively; last occurrence wins (`main.c:201-204`). Defaults are `TM_LOG_N` and trace 0 (`sources/tormin/protocol/common/util.c:35-45`). |
| Unknown flag | Prints usage and returns 2 (`main.c:205-209`). |

Valued options consume the next argument even when it resembles another option. In particular, a bare `--fetch` or `--resolve` does not itself produce usage/error; it can result in the default SOCKS mode because the corresponding pointer remains NULL.

### Dispatch precedence

The actual order is (`main.c:227-392`):

1. If `fetch_url || resolve_host`, call `tormin_bootstrap` once (`main.c:229-238`).
2. If `fetch_url`, run fetch; else if `resolve_host`, run resolve; else if `build_only`, run build-only (`main.c:239-359`).
3. If `socks_ep` is non-NULL, run SOCKS after the preceding branch (`main.c:360-391`).

Consequences:

- Fetch wins over resolve when both are supplied; resolve is skipped.
- Fetch/resolve win over build-only. Build-only+SOCKS never reaches SOCKS because build-only loops forever.
- A successful fetch/resolve can be followed by SOCKS; its result overwrites the previous `rc` (`main.c:390`).
- A failure that executes `break` skips the SOCKS branch and goes to shared cleanup.

## 3. Branch behavior and errors

### URL handling and fetch

- `url_split` accepts only exact lowercase `http://`, requires a nonempty host shorter than 256 bytes, defaults to port 80/path `/`, and rejects an explicit port followed by `/path`: the port parser receives the entire remainder including the path. Path truncation is not reported (`main.c:67-93`). This validation happens after the initial bootstrap.
- Exact lowercase host suffix `.onion` selects the onion branch; matching is case-sensitive (`main.c:241-254`).
- Clearnet fetch calls `tormin_http_get` with the original URL and a 65536-byte buffer (`main.c:319-333`). The API sends HTTP/1.0 GET, caps retained response bytes at capacity-1, strips LF-LF or CRLF-CRLF headers when present, and returns success only for parsed 2xx status (`sources/tormin/tormin.c:297-416`). Main prints the body and sets `rc=0` only on API success.
- Onion fetch opens a rendezvous and stream, sends GET, and reads into the same-sized array (`main.c:256-318`). Request formatting/write failure sets `err`; a stream read error merely breaks the receive loop without setting `err`. Therefore, after successful open/connect, a read error can still reach header stripping/output and set `rc=0`, including with empty or partial output. Stream and rendezvous are closed afterward. The source itself notes this at `main.c:158-159`.

### Resolve, build-only, and SOCKS

- Resolve calls `tormin_resolve`, prints the dotted IPv4 result and sets `rc=0` on success; failure leaves `rc=1` and prints the client error (`main.c:335-348`). The public wrapper builds a circuit on demand when needed (`tormin.c:243-267`).
- Build-only calls `tormin_build_circuit(client, 0, timeout)`, prints `circuit ready; Ctrl-C to exit`, then sleeps 1000 ms forever through the reference clock. It never reaches `tormin_free` (`main.c:349-359`). The public build wrapper bootstraps on demand with at least a 30000 ms bootstrap budget (`tormin.c:151-166`).
- SOCKS parsing uses the last colon, truncates the IP portion to 63 bytes, accepts decimal port 0..65535, and defaults to port 9150 without a colon. Invalid ports set `rc=2`; otherwise `tormin_serve_socks` is called and nonzero return maps to `rc=1`, zero to `rc=0` (`main.c:360-391`).
- `tormin_serve_socks` binds/listens, allocates SOCKS state, and loops on `tm_socks_serve_once`; accept error terminates the loop and frees SOCKS state/listener (`tormin.c:418-448`; `sources/tormin/protocol/ext-spec/socks.c:462-475`). Thus accept-error termination returns serve 0/CLI 0, while bind/allocation failure returns -1/CLI 1. No SIGINT handler is installed (`include/tormin/tormin.h:392-409`).

### Return codes and cleanup

- Parse errors return 2 before initialization. `tormin_init` failure returns 1; client allocation failure returns 1 (`main.c:177-225`).
- Bootstrap/fetch/resolve/circuit/onion-open/connect and SOCKS bind/allocation failures use `rc=1`, unless a specific malformed-URL/bad-SOCKS-port path assigned `rc=2` (`main.c:226-392`).
- Except for early returns before client allocation and the intentional infinite build-only path, dispatch ends at `tormin_free(client)` (`main.c:392-394`). `tormin_free` destroys owner circuit/streams/TLS context and frees bootstrap state when booted (`tormin.c:117-126`; `sources/tormin/protocol/tor-spec/client.c:47-65`; `sources/tormin/protocol/dir-spec/bootstrap.c:330-337`).
- Main never calls `tormin_cleanup`. On Windows, `WSAStartup` state remains for process lifetime, as documented in `include/tormin/tormin.h:124-130`.

## 4. Backend selection and implementations

`cmake/TorminBackends.cmake:10-26` selects:

| Platform | Transport | Clock | Store | Aggregate |
|---|---|---|---|---|
| Windows | `winsock` | `win` | `fs` | `reference.c` |
| POSIX (macOS/Linux) | `posix` | `posix` | `posix` | `reference_posix.c` |

Platform detection is in `cmake/modules/PlatformSupport.cmake:3-19`; unsupported platforms fail at `CMakeLists.txt:8-14`. Cache variables can select only the accepted platform families; crypto and TLS currently accept only `openssl` (`TorminBackends.cmake:22-41`). Selected sources are assembled at `TorminBackends.cmake:74-80`.

The aggregates are exactly:

- `sources/tormin-cli/backends/reference.c:19-21`: Winsock transport, Windows clock, filesystem store, OpenSSL crypto/TLS.
- `sources/tormin-cli/backends/reference_posix.c:3-5`: POSIX transport/clock/store, OpenSSL crypto/TLS.

The core `tormin` static library contains protocol/API objects and exposes only the public include directory. Reference objects are separate (`tormin_backends`), with `tormin_backends_lib` for archive consumers; the CLI links core + backend objects + `TM_EXT_LIBS` (`CMakeLists.txt:69-95`).

### Scoped backend files

- `transport/posix.c:17-266`: AF_INET nonblocking TCP, strict `inet_pton`, `fcntl(O_NONBLOCK)`, poll/SO_ERROR, listener backlog 16, nonblocking accept, would-block=0 and EOF=-2. `px_init` is a no-op.
- `transport/winsock.c:31-291`: Winsock 2.2, `InetPtonA`, `FIONBIO`, `select`, `SO_ERROR`, SOCKET handles widened to `tormin_handle`. `set_nb` ignores ioctl failure; `tr_init` has an unsynchronized static `done` (`winsock.c:41-71`).
- `clock/posix.c:9-39`: `clock_gettime` monotonic/realtime and `nanosleep`; query failure returns 0 and sleep retries only on EINTR.
- `clock/win.c:9-68`: QPC/FILETIME/Sleep; lazily cached frequency is unsynchronized and query results are ignored.
- `store/posix.c:13-147`: mutable global root, key validation, `$TMPDIR/tormin-cache` or `/tmp/tormin-cache`, mode 0700 mkdir, whole-file put/get with malloc'd get results. `set_dir` is unsynchronized and NULL/empty leaves the root unchanged (`store/posix.c:16-40`).
- `store/fs.c:35-178`: fixed global `g_dir`, `GetTempPathA` + `tormin-cache`, `_mkdir`, `fopen_s`/`fopen`, raw `dir\name` paths. Several mkdir/close/truncation errors are unchecked; its comments note separator keys can escape the root (`store/fs.c:77-93`).
- `crypto/openssl.c:48-1341`: EVP hashes/SHAKE/HMAC/HKDF, AES-CTR, X25519, Ed25519 EVP operations, DER/RSA verification, and BIGNUM Ed25519 group arithmetic. `RAND_bytes` retries once then calls `abort()` on failure (`crypto/openssl.c:48-59`). Complete table is at `crypto/openssl.c:1311-1341`.
- `tls/openssl.c:54-389`: TLS 1.2 minimum, disabled compression/renegotiation/tickets, partial/moving writes, client `SSL_VERIFY_NONE`, P-256 self-signed server certificate, session handshake/I/O/peer DER/exporter, and caller-owned socket on free. TLS chain authentication is intentionally not provided (`tls/openssl.c:54-97`).

### Dependencies

- Windows defaults to vendored OpenSSL: `third_party/libssl.lib`, `third_party/libcrypto.lib`, headers under `third_party/src/openssl-3.2.3/include`, and DLLs under `third_party/bin` copied to build/install output. Non-Windows defaults to system OpenSSL via `find_package(OpenSSL REQUIRED)` and `OpenSSL::SSL`/`OpenSSL::Crypto` (`TorminBackends.cmake:43-62`; `cmake/modules/OpenSSLSupport.cmake:3-23`; `CMakeLists.txt:97-119`).
- Windows consumers link `ws2_32.lib` and `crypt32.lib`; POSIX consumers require `Threads::Threads` plus OpenSSL (`TorminBackends.cmake:64-72`). Non-Windows builds define `_GNU_SOURCE` and `_POSIX_C_SOURCE=200809L` (`CMakeLists.txt:8-10`).
- Test support directly uses OpenSSL EVP/RSA/DER helpers (`tests/support/mocknet_backend.h:8-12`; `tests/support/rsa_der.h:1-86`).

## 5. Threading and synchronization

The product API requires one calling thread and says the library spawns no threads (`include/tormin/tormin.h:30-31`; `sources/tormin/protocol/tor-spec/client.c:6-8`). Scoped state is not generally locked: `tm_if`, log/trace globals, Winsock `done`, Windows clock frequency, store roots, and bootstrap's static digest scratch are single-thread/calling-thread assumptions (`sources/tormin/protocol/common/ifaces.h:16-22`; `sources/tormin/protocol/common/util.c:14-22`; `sources/tormin/protocol/dir-spec/bootstrap.c:22-27`, `bootstrap.c:290-303`).

The mock integration deliberately creates one thread per relay plus directory, optional HSDir, and echo threads, with a separate local SOCKS thread in the scenario (`tests/support/mocknet_run.c:1482-1590`; `tests/integ/it_mocknet.c:322-337`). It uses volatile stop/ready flags, interlocked HSDir counter/ready operations, and global `gp_mock`; POSIX compatibility maps Windows thread primitives to pthreads and a mutex (`mocknet_run.c:108-194`; `tests/support/platform_compat.h:70-89`, `platform_compat.h:134-226`). Shutdown sets stop flags, waits up to 2000 ms per worker, then releases resources even if a wait timed out (`mocknet_run.c:1593-1642`; `sources/tormin/protocol/common/proto.h:617-620`).

## 6. Test and fuzz coverage

- `TORMIN_BUILD_TESTS=ON` and `TORMIN_LIVE=OFF` by default (`cmake/TorminBuild.cmake:9-11`).
- CMake declares 14 unit executables: pure `test_cell`, `test_util`, `test_policy`; crypto `test_cert`, `test_circuit`, `test_consensus`, `test_crypto`, `test_ntor`, `test_ntor3`, `test_ntor3_vec`, `test_pathsel`, `test_rend`; reference `test_channel`, `test_onion`. Pure tests register no interfaces; crypto tests use `tormin_interfaces_test`; reference tests link full reference backends. `test_onion` gets mocknet sources and a 90 s timeout (`CMakeLists.txt:124-174`).
- `api_proof` only checks version printing, reference registration, and transport init; it does not build a circuit or use the network (`tests/api_proof/api_proof.c:4-12`; `CMakeLists.txt:176-180`).
- `it_mocknet` is a 120 s integration test covering three-relay bootstrap/signature quorum, three-hop ntor/EXTEND2 circuit, echo stream, RESOLVE with IPv6-before-IPv4, exit-policy rejection and exact BEGIN/END bodies, and local SOCKS5 CONNECT tunneling (`tests/integ/it_mocknet.c:79-97`, `it_mocknet.c:123-196`, `it_mocknet.c:198-320`, `it_mocknet.c:322-433`). Its configuration `{NULL,3}` does not enable HSDir (`it_mocknet.c:132-146`).
- `lt_live` and `lt_onion` are always compiled with tests but registered only with `TORMIN_LIVE=ON`, with live label and 1200 s timeout (`CMakeLists.txt:190-200`). `lt_live` covers real bootstrap/quorum/circuit/HTTP versus direct resolution and skips several network/setup failures (`tests/live/lt_live.c:92-249`). `lt_onion` covers public onion open/connect/HTTP response/HTML checks and skips bootstrap failure but fails when no response is captured (`tests/live/lt_onion.c:117-363`). Skips return 0 through `T_REPORT`, so a skipped live run is not proof of success (`tests/test.h:202-227`).
- Offline crypto test interfaces fail closed for transport/TLS, use an in-memory store and C-standard clock, and combine these with OpenSSL crypto (`tests/support/test_interfaces.c:13-339`).

Fuzzing is optional (`TORMIN_BUILD_FUZZ=OFF`, sanitizer default ON). CMake builds a separate instrumented `tormin_fuzz` library without reference backend objects and six libFuzzer harnesses (`cmake/FuzzSupport.cmake:1-69`):

1. `fuzz_util`: numeric and port-list parsers (`tests/fuzz/fuzz_util.c:10-40`).
2. `fuzz_consensus`: consensus parse/free (`tests/fuzz/fuzz_consensus.c:9-22`).
3. `fuzz_authkeys`: authority-key parse/free; without crypto backend, complete certificate verification is rejected before successful admission (`tests/fuzz/fuzz_authkeys.c:1-26`).
4. `fuzz_torcert`: borrowed-input DER parse (`tests/fuzz/fuzz_torcert.c:7-14`).
5. `fuzz_hs_desc`: outer descriptor parse/free (`tests/fuzz/fuzz_hs_desc.c:9-21`).
6. `fuzz_microdesc`: microdescriptor parse with adopted-buffer cleanup (`tests/fuzz/fuzz_microdesc.c:8-20`).

Text harnesses use a 1 MiB-capped NUL-terminated copy (`tests/fuzz/fuzz_support.h:11-21`; `tests/fuzz/fuzz_support.c:9-22`). `tests/fuzz/run_fuzz.py:45-52`, `run_fuzz.py:151-242`, and `run_fuzz.py:280-357` own per-target limits/budgets, unique-seed copying, concurrency, process timeouts/RSS/allocation limits, logs, artifacts, reproduction commands, and `summary.json`. The README identifies remaining coverage gaps, especially backend-less authkeys verification and large live documents (`tests/fuzz/README.md:19-54`); these are documentation claims about coverage, not proof of exhaustive fuzzing.

## 7. Documentation-versus-source cautions

- ADR-013 says registration is “set once” and describes a link-time error for forgotten registration (`docs/decisions/ADR-013-backend-interfaces.md:12-33`). Current code permits replacement and generally fails closed at runtime (for example `sources/tormin/protocol/common/net.c:24-31` and `sources/tormin/protocol/dir-spec/cache.c:16-36`). Treat the ADR as design intent, not a literal description of every edge case.
- README calls `--timeout` a “global timeout” (`README.md:155-165`), but the public contract says timeouts are budgets and not necessarily hard bounds on every phase (`include/tormin/tormin.h:22-23`, `tormin.h:224-231`, `tormin.h:384-385`).
- `docs/RUNNING-PROOF.md` is dated capture evidence, not a current run (`docs/RUNNING-PROOF.md:3-14`). Its SOCKS bootstrap statement (`RUNNING-PROOF.md:63-68`) is not what the CLI source does: SOCKS-only dispatch has no initial `tormin_bootstrap`/`tormin_build_circuit` (`main.c:229-238`, `main.c:360-391`). CONNECT's helper calls internal `tm_client_build` directly, while RESOLVE requires an already-up circuit (`sources/tormin/protocol/ext-spec/socks.c:43-50`, `socks.c:209-257`; `sources/tormin/protocol/tor-spec/client.c:689-695`).
- Source-verified CLI caveats to preserve in the architecture artifact: fetch-over-resolve precedence, build-only's unreachable SOCKS/cleanup path, explicit-port-plus-path URL rejection, and onion read errors potentially returning success.

No scoped source-analysis items remain; parent integration is the remaining step.
