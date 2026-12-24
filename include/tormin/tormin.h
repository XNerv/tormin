/**
 * @file
 * @brief tormin - a minimal Tor client library.
 *
 * This is the ONLY public header. Everything else in the tree is internal
 * (headers sit beside each module under sources/tormin/protocol/): wire
 * formats, crypto, directory parsing, path selection.
 *
 * Section 1 is the public client API: opaque handles, lifecycle, circuits,
 * streams, directory lookups, convenience front-ends, v3 onion services and
 * error reporting. Section 2 declares the backend interfaces (network,
 * clock, storage, crypto, TLS) that an embedder MUST supply; the product
 * libraries ship no implementation (ADR-013).
 *
 * Conventions across the whole API:
 * - A call that can fail returns 0 (or a non-NULL handle) on success and
 * -1 (or NULL) on failure; consult tormin_last_error() for the cause.
 * - Every timeout_ms is a whole-call budget in milliseconds.
 * - Handles are opaque; never dereference or copy them.
 * - Handle release follows a pattern: _free on the root handle (tormin),
 * _close on network resources (tormin_stream, tormin_onion), and _destroy
 * on the circuit (tormin_destroy_circuit). The difference is historical:
 * _destroy allows later reconstruction on the same handle, while
 * _close/_free release the handle.
 * - The library does all work on the calling thread and spawns no threads;
 * drive each client from a single thread.
 * - The public API uses int for lengths (len/cap/n) for compatibility with
 * Winsock sockets; the Section 2 backends use size_t because they do not
 * touch sockets directly. Negative lengths in the public API are treated
 * as error (-1).
 *
 * Typical use:
 * @code{.c}
 * tormin_set_interfaces(&tormin_interfaces_reference);
 * tormin_init();
 * tormin *client = tormin_new();
 * tormin_bootstrap(client, 120000);
 * if (tormin_build_circuit(client, 80, 90000) != 0)
 * {
 *     fprintf(stderr, "%s\n", tormin_last_error(client));
 *     tormin_free(client);
 *     return 1;
 * }
 * tormin_stream *stream = tormin_connect(client, "example.com", 80, 30000);
 * if (!stream)
 * {
 *     fprintf(stderr, "%s\n", tormin_last_error(client));
 *     tormin_free(client);
 *     return 1;
 * }
 * tormin_stream_write(stream, req, reqlen, &n, 20000);
 * while (tormin_stream_read(stream, buf, sizeof buf, &n, 25000) == 0 && n)
 * {
 *     fwrite(buf, 1, n, stdout);
 * }
 * tormin_stream_close(stream);
 * tormin_free(client);
 * tormin_cleanup();
 * @endcode */
#ifndef TORMIN_H
#define TORMIN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

    /* =========================================================================
     * Section 1 - PUBLIC CLIENT API
     *
     * Opaque client handles and the operations on them. One client instance
     * drives one circuit; streams ride that circuit. See the file banner for
     * the return-value and timeout conventions.
     * =========================================================================
     */

    /* ---- opaque handles ---- */

    /** @brief An opaque client instance.
     *
     * Created by tormin_new(), released by tormin_free(). Not copyable; one
     * instance owns one circuit and the streams on it. */
    typedef struct tormin tormin;

    /** @brief One stream on its client's circuit.
     *
     * Created by tormin_connect() or tormin_onion_connect(); released by
     * tormin_stream_close(). */
    typedef struct tormin_stream tormin_stream;

    /** @brief One rendezvous with a v3 onion service.
     *
     * Created by tormin_onion_open(); released by tormin_onion_close(). */
    typedef struct tormin_onion tormin_onion;

    /* ---- library lifecycle ---- */

    /** @brief Initialize the transport backend only (no crypto provider
     * initialization is done here).
     * @return 0 on success; -1 if no transport is registered or its init
     * failed. */
    int tormin_init (void);

    /** @brief No-op teardown hook: there is nothing to release.
     * @note tormin_init() only calls the transport init; the reference
     * transport has no cleanup hook and keeps its startup state for the life
     * of the process. */
    void tormin_cleanup (void);

    /** @brief Version string of this library, e.g. "tormin 0.2".
     * @return A static string, valid for the life of the process. Never NULL.
     */
    const char * tormin_version (void);

    /* ---- diagnostics ---- */

/** @brief Errors only (ERROR lines still print). */
#define TORMIN_LOG_SILENT 0

/** @brief Errors and warnings (not the default; the default floor is 2). */
#define TORMIN_LOG_NOTICE 1

/** @brief Errors, warnings and notices (the default floor). */
#define TORMIN_LOG_VERBOSE 2

/** @brief Errors, warnings, notices and debug protocol trace. */
#define TORMIN_LOG_DEBUG 3

    /** @brief Trace stream bitmasks, for tormin_set_trace(). */
#define TORMIN_TRACE_CELLS 1 /**< Cell-level trace. */
#define TORMIN_TRACE_WIRE 2  /**< Wire-level trace. */

    /** @brief Set the verbosity floor.
     * @param level A TORMIN_LOG_* value (in). */
    void tormin_set_log_level (int level);

    /** @brief Turn trace streams on.
     * @param bits A TORMIN_TRACE_* mask (in); ORed into the current selection,
     * never cleared from here.
     * @note The current API does not expose a way to disable trace streams
     * that are already enabled without restarting the process. Bits are only
     * ORed; restart to clear them. */
    void tormin_set_trace (int bits);

    /* ---- client instance ---- */

    /** @brief Create a new client instance.
     *
     * Allocates the handle; touches nothing on the network.
     * @return The handle, or NULL if it could not be allocated. */
    tormin * tormin_new (void);

    /** @brief Close the circuit and release everything the instance owns.
     * @param client Client handle (in; NULL is ignored). */
    void tormin_free (tormin * client);

    /** @brief Directory bootstrap: authority key-certs, a signature-verified
     * consensus and the documents it references.
     *
     * timeout_ms bounds the whole operation. Idempotent: a second call on an
     * already-booted client returns 0 without re-fetching.
     * @param client Client handle (in/out).
     * @param timeout_ms Whole-call budget (in).
     * @return 0 on success (also 0 when already booted); -1 on failure
     * (consult tormin_last_error()).
     * @see tormin_build_circuit().
     */
    int tormin_bootstrap (tormin * client, int timeout_ms);

    /** @brief Build a three-hop circuit (guard, middle, exit) able to carry
     * streams to want_port.
     *
     * Retries internally within the timeout for the circuit build. want_port 0
     * means no particular port is needed. Bootstraps on demand.
     * @param client Client handle (in/out; bootstraps on demand).
     * @param want_port The port a stream will need (in).
     * @param timeout_ms Circuit-build budget (in); the on-demand bootstrap is
     *                   given max(timeout_ms, 30000), so a timeout_ms below
     *                   30000 does not bound the bootstrap phase.
     * @return 0 when the circuit is up; -1 on failure (consult
     * tormin_last_error()).
     * @see tormin_bootstrap(). */
    int tormin_build_circuit (tormin * client, uint16_t want_port,
                              int timeout_ms);

    /** @brief Report whether a live circuit is established.
     * @param client Client handle (in; NULL reads as not ready).
     * @return 1 if a live circuit is established, else 0. */
    int tormin_is_ready (const tormin * client);

    /** @brief Tear the current circuit down (it is also rebuilt on demand).
     * @param client Client handle (in; NULL is ignored). */
    void tormin_destroy_circuit (tormin * client);

    /* ---- streams ---- */

    /** @brief Open a stream to host:port through the exit.
     *
     * host may be a dotted IPv4 (sent directly) or a hostname (resolved by the
     * exit). Builds a circuit on demand.
     * @param client Client handle (in/out; builds a circuit on demand).
     * @param host The target (in).
     * @param port Destination port (in).
     * @param timeout_ms Whole-call budget (in).
     * @return The stream, or NULL + tormin_last_error() for the cause.
     * @see tormin_onion_connect(). */
    tormin_stream * tormin_connect (tormin * client, const char * host,
                                    uint16_t port, int timeout_ms);

    /** @brief Write bytes to a stream.
     * @param stream Stream (in/out).
     * @param data Bytes to send (in).
     * @param len Count (in; a negative len fails).
     * @param written Bytes accepted (out; may be NULL).
     * @param timeout_ms Whole-call budget (in).
     * @return 0 when all len bytes were accepted, or when the deadline
     * passed after at least one chunk was accepted (then *written < len); -1
     * on failure or timeout waiting for flow-control capacity. The
     * onion-stream variant instead returns -1 on a packing timeout. */
    int tormin_stream_write (tormin_stream * stream, const void * data, int len,
                             int * written, int timeout_ms);

    /** @brief Read up to cap bytes from a stream.
     *
     * A return of 0 with *n == 0 means the peer closed (END received); a return
     * of 0 with *n > 0 delivers data.
     * @param stream Stream (in/out).
     * @param buf Destination (out).
     * @param cap Its size (in).
     * @param n Bytes delivered (out; may be NULL).
     * @param timeout_ms Wait budget (in).
     * @return 0 with data delivered or at peer close; -1 on timeout, pump
     * failure, or a dead stream / circuit. There is no clean-timeout 0 and
     * no retry-budget distinction, and a timeout does not set
     * tormin_last_error(). */
    int tormin_stream_read (tormin_stream * stream, void * buf, int cap,
                            int * n, int timeout_ms);

    /** @brief Send END if the stream is still open and release the handle.
     * @param stream Stream (in; NULL is ignored).
     * @see tormin_onion_close(). */
    void tormin_stream_close (tormin_stream * stream);

    /* ---- directory lookups through the circuit ---- */

    /** @brief Resolve host to a dotted-quad string via the exit.
     *
     * Builds a circuit on demand. out_cap must be >= 16.
     * @param client Client handle (in/out; builds a circuit on demand).
     * @param host The name (in).
     * @param out The quad (out).
     * @param out_cap Its size (in).
     * @param timeout_ms Whole-call budget (in).
     * @return 0 on success; -1 on failure (consult tormin_last_error()).
     * @see tormin_resolve_reverse(). */
    int tormin_resolve (tormin * client, const char * host, char * out,
                        int out_cap, int timeout_ms);

    /** @brief Reverse lookup (in-addr.arpa) of a dotted-quad.
     *
     * Builds a circuit on demand. out_cap must be >= 32; a returned name longer
     * than out_cap - 1 fails.
     * @param client Client handle (in/out; builds a circuit on demand).
     * @param ipv4 The address to map (in).
     * @param out The name (out).
     * @param out_cap Its size (in).
     * @param timeout_ms Whole-call budget (in).
     * @return 0 on success; -1 on failure (consult tormin_last_error()).
     * @see tormin_resolve(). */
    int tormin_resolve_reverse (tormin * client, const char * ipv4, char * out,
                                int out_cap, int timeout_ms);

    /* ---- convenience front-ends ---- */

    /** @brief Blocking HTTP/1.0 GET over a fresh stream.
     *
     * buf receives the response body (headers stripped); *status receives the
     * HTTP code (0 on transport failure).
     * @param client Client handle (in/out).
     * @param url An http:// URL (in).
     * @param buf The body (out, NUL-terminated).
     * @param buf_cap Its size (in).
     * @param status The code (out; may be NULL).
     * @param timeout_ms Whole-call budget (in).
     * @return 0 on a 2xx response; -1 on failure (consult
     * tormin_last_error()). */
    int tormin_http_get (tormin * client, const char * url, char * buf,
                         int buf_cap, int * status, int timeout_ms);

    /** @brief Serve SOCKS5 (CONNECT, RESOLVE extensions) on addr:port in a
     * blocking loop until the listen socket fails. Blocks.
     * @param client Client handle (in/out; it owns the circuits this serves).
     * @param addr The bind address (in).
     * @param port The listen port (in; 0 = ephemeral).
     * @warning Blocks the calling thread until the listen socket fails; no
     * SIGINT handler is installed, so a console SIGINT uses the process default
     * action instead of returning. While serving SOCKS, the same client handle
     * must not be used for other API calls (the library creates no threads);
     * use a separate instance for concurrent work.
     * @return 0 when the serve loop breaks on a listen-socket failure; -1 on
     * NULL client or addr, bind failure, or allocation failure. */
    int tormin_serve_socks (tormin * client, const char * addr, uint16_t port);

    /* ---- v3 onion services (client side) ---- */

    /** @brief Connect to a v3 onion service.
     *
     * @par Pipeline
     * 1. Fetch - resolve the descriptor ANONYMOUSLY over dedicated three-hop
     * BEGIN_DIR circuits (single-hop requests are refused by the network;
     * ADR-012 decision 1,
     * docs/torspec/spec/tor-spec/opening-streams.md#opening-a-directory-stream,
     * docs/torspec/spec/rend-spec/deriving-keys.md).
     * 2. Decrypt - decrypt both descriptor layers.
     * 3. Rendezvous - establish a rendezvous circuit
     * (docs/torspec/spec/rend-spec/rendezvous-protocol.md#EST_REND_POINT).
     * 4. Intro - introduce via an introduction circuit
     * (docs/torspec/spec/rend-spec/introduction-protocol.md#SEND_INTRO1).
     * 5. Handshake - finish the hs-ntor handshake
     * (docs/torspec/spec/rend-spec/rendezvous-protocol.md#JOIN_REND).
     *
     * timeout_ms bounds the pipeline after the on-demand bootstrap; the
     * bootstrap is given max(timeout_ms, 30000).
     * @param client Client handle (in/out; bootstraps on demand).
     * @param onion_addr_with_dotonion "xxxxxxxx.onion" (in).
     * @param timeout_ms Budget for the pipeline after bootstrap (in; the
     *                   bootstrap uses max(timeout_ms, 30000)).
     * @return The rendezvous, or NULL + tormin_last_error(), which names the
     * failing stage: fetch, decrypt, rendezvous, intro, handshake or stream. */
    tormin_onion * tormin_onion_open (tormin *     client,
                                      const char * onion_addr_with_dotonion,
                                      int          timeout_ms);

    /** @brief Close all circuits of this rendezvous and release the handle.
     * @param rend The rendezvous (in; NULL is accepted).
     * @return 0 always.
     * @see tormin_stream_close(). */
    int tormin_onion_close (tormin_onion * rend);

    /** @brief Open a stream to the service on port.
     *
     * BEGIN ":<port>" with an empty target address on the joined rendezvous
     * circuit (docs/torspec/spec/rend-spec/managing-streams.md#send-begin). The
     * returned handle works with tormin_stream_read/write/close.
     * @param rend The rendezvous (in/out).
     * @param port The service port (in).
     * @param timeout_ms Whole-call budget (in; <= 0 falls back to a built-in
     *                   60 s).
     * @return The stream, or NULL + tormin_last_error().
     * @see tormin_connect(). */
    tormin_stream * tormin_onion_connect (tormin_onion * rend, uint16_t port,
                                          int timeout_ms);

    /** @brief Canonical service id: 56 base32 characters + ".onion"
     * (docs/torspec/spec/rend-spec/encoding-onion-addresses.md).
     * @param rend The rendezvous (in).
     * @return Static-per-handle text, valid until tormin_onion_close(); NULL
     * when rend is NULL. Never NULL on a live handle. */
    const char * tormin_onion_service_id (const tormin_onion * rend);

    /* ---- errors ---- */

    /** @brief Last error message recorded for a client.
     * @param client Client handle (in; NULL gives NULL).
     * @return The recorded message, or NULL when no failure has been
     * recorded yet. A recorded message is not cleared by later successful
     * calls; it is overwritten only by the next recorded failure. */
    const char * tormin_last_error (const tormin * client);

    /* =========================================================================
     * Section 2 - BACKEND INTERFACES
     *
     * tormin touches the network, the clock, the filesystem, cryptography and
     * TLS ONLY through the function tables below. The product libraries ship NO
     * implementation: IMPLEMENTATION IS REQUIRED by the embedder (ADR-013).
     * Reference implementations, one file per interface,
     * live in sources/tormin-cli/backends/ and are aggregated in
     * tormin_interfaces_reference (link them, or provide your own tables).
     *
     * Every table pointer and every function pointer below MUST be non-NULL
     * unless documented optional. All callbacks run on the single thread that
     * drives the library. OUT buffers marked "malloc" are allocated with
     * malloc() and released by the caller with free(). C99 types only.
     * =========================================================================
     */

    /** @brief An opaque transport handle; 0 means invalid. */
    typedef uintptr_t tormin_handle;

    /** @brief Network transport: nonblocking TCP over IPv4 dotted literals. */
    typedef struct tormin_transport
    {
        /** @brief Startup (socket library init). Idempotent.
         * @return 0 on success; -1 fails. */
        int (*init)(void);

        /** @brief Start a nonblocking connect.
         * @param out The new handle (out).
         * @param addr Dotted-quad (in).
         * @param port The peer port (in).
         * @return 1 connected already, 0 in progress, -1 error. */
        int (*dial)(tormin_handle * out, const char * addr, uint16_t port);

        /** @brief Poll a connect started with 0.
         * @param sock The handle from dial (in).
         * @return 0 still connecting, 1 ok, -1 failed. */
        int (*dial_poll)(tormin_handle sock);

        /** @brief Bind+listen on addr:port (port 0 = ephemeral; addr NULL =
         * loopback).
         * @param addr The endpoint (in).
         * @param port The endpoint (in).
         * @param bound The port actually taken (out; may be NULL).
         * @return The listener handle, or 0 on error. */
        tormin_handle (*listen)(const char * addr, uint16_t port,
                                uint16_t * bound);

        /** @brief Nonblocking accept.
         * @param listener The socket to take from (in).
         * @param out The peer handle (out).
         * @param peer_ip_be The peer address (out; may be NULL). Uses the same
         *                   convention as dotted-quad parsing: the first octet
         *                   is the low byte.
         * @param peer_port The peer port (out; may be NULL).
         * @return 1 accepted (handle filled, and peer fields filled when
         * non-NULL), 0 nothing pending, -1 error. */
        int (*accept)(tormin_handle listener, tormin_handle * out,
                      uint32_t * peer_ip_be, uint16_t * peer_port);

        /** @brief Wait readable.
         * @param sock The handle (in).
         * @param timeout_ms The whole-wait budget (in; < 0 waits indefinitely,
         *                   with no timeout).
         * @return 1 yes, 0 timeout, -1 error. */
        int (*readable)(tormin_handle sock, int timeout_ms);

        /** @brief Write.
         * @param sock The handle (in).
         * @param buf Bytes to send (in).
         * @param len Count (in).
         * @return Bytes accepted (> 0), 0 would block, -1 error. */
        int (*send)(tormin_handle sock, const void * buf, int len);

        /** @brief Read.
         * @param sock The handle (in).
         * @param buf Destination (out).
         * @param cap Its size (in).
         * @return Bytes delivered (> 0), 0 would-block, -1 error, -2 peer
         * closed (orderly EOF). */
        int (*recv)(tormin_handle sock, void * buf, int cap);

        /** @brief Close and release the handle.
         * @param sock The handle (in; not used again afterwards). */
        void (*close)(tormin_handle sock);

        /** @brief OPTIONAL escape hatch: the underlying OS socket as an int,
         * for TLS backends that attach file descriptors.
         * @param sock The handle (in).
         * @return The handle value cast to int; 0 for handle 0, and no other
         * error value - the reference implementation cannot fail here. */
        int (*native)(tormin_handle sock);
    } tormin_transport;

    /** @brief Time. All callbacks are no-argument except sleep_ms. */
    typedef struct tormin_clock
    {
        /** @brief Monotonic clock, milliseconds.
         * @return Milliseconds from an unspecified origin - only differences
         * mean anything; no failure path in the reference implementation. */
        int64_t (*now_ms)(void);

        /** @brief Wall clock, ms since the Unix epoch.
         * @return Milliseconds since 1970-01-01 (the reference
         * implementation reads a 100 ns clock and has no failure path). */
        int64_t (*wall_ms)(void);

        /** @brief Sleep.
         * @param millis Milliseconds (in; <= 0 returns immediately). */
        void (*sleep_ms)(int millis);
    } tormin_clock;

    /** @brief Key/value document storage (directory caches; survive restarts).
     */
    typedef struct tormin_store
    {
        /** @brief Persist data under name.
         * @param name The document key (in).
         * @param data The payload (in).
         * @param len Its size (in).
         * @return 0 on success; -1 error. */
        int (*put)(const char * name, const void * data, size_t len);

        /** @brief Load name.
         * @param name The key (in).
         * @param data The payload (out; caller frees).
         * @param len Its size (out).
         * @return 0 on success (malloc OUT); -1 absent or error. */
        int (*get)(const char * name, void ** data, size_t * len);

        /** @brief OPTIONAL relocate storage root.
         * @param dir The new root (in; may be NULL). NULL or an empty string
         *            keeps the current root and never resets to the backend
         *            default. */
        void (*set_dir)(const char * dir);
    } tormin_store;

    /** @brief Hash algorithm selectors, for md_new() and rsa_verify(). */
#define TORMIN_HASH_SHA1 0     /**< SHA-1 (20-byte digest). */
#define TORMIN_HASH_SHA256 1   /**< SHA-256 (32-byte digest). */
#define TORMIN_HASH_SHA3_256 2 /**< SHA3-256 (32-byte digest; md_new only). */

    /** @brief Cryptographic primitives, byte-level
     * (docs/torspec/spec/tor-spec/preliminaries.md).
     *
     * Everywhere below: msg/n are the message (in: n bytes at msg), out the
     * destination (out), key/pub/priv/sig the key material (roles per member).
     *
     * @par Spec
     * - docs/torspec/spec/tor-spec/preliminaries.md: byte-level primitives,
     *   random values, X25519, RSA digests.
     * - docs/torspec/spec/tor-spec/setting-circuit-keys.md: HKDF-SHA256.
     * - docs/torspec/spec/rend-spec/deriving-keys.md: Ed25519 keys.
     */
    typedef struct tormin_crypto
    {
        /** @brief CSPRNG.
         * @warning Fail-stop contract: a backend that cannot obtain entropy
         * MUST abort the process; it must never return weak material.
         * There is no return code; failure is fatal by contract.
         * See docs/torspec/spec/tor-spec/preliminaries.md#ciphers.
         * @param out Destination (out).
         * @param n Byte count (in).
         */
        void (*rand)(void * out, size_t n);

        /** @brief SHA-1.
         * @warning SHA-1 is collision-broken. Use it only where the Tor spec
         * mandates it; prefer SHA-256 or SHA3-256 for security-critical
         * digests.
         * @param msg Message (in).
         * @param n Its size (in).
         * @param out Destination (out: 20 bytes).
         * @return 0 on success; -1 on failure. */
        int (*sha1)(const void * msg, size_t n, uint8_t out[20]);

        /** @brief SHA-256.
         * @param msg Message (in).
         * @param n Its size (in).
         * @param out Destination (out: 32 bytes).
         * @return 0 on success; -1 on failure. */
        int (*sha256)(const void * msg, size_t n, uint8_t out[32]);

        /** @brief SHA3-256.
         * @param msg Message (in).
         * @param n Its size (in).
         * @param out Destination (out: 32 bytes).
         * @return 0 on success; -1 on failure. */
        int (*sha3_256)(const void * msg, size_t n, uint8_t out[32]);

        /** @brief SHAKE256 extendable output.
         * @param msg Message (in).
         * @param n Its size (in).
         * @param out Destination (out).
         * @param outlen Destination size (in).
         * @return 0 on success; -1 on failure. */
        int (*shake256)(const void * msg, size_t n, uint8_t * out,
                        size_t outlen);

        /** @brief HMAC-SHA256.
         * @param key Key (in: klen bytes).
         * @param klen Key size (in).
         * @param msg Message (in).
         * @param n Its size (in).
         * @param out Destination (out: 32 bytes).
         * @return 0 on success; -1 on failure. */
        int (*hmac_sha256)(const uint8_t * key, size_t klen, const void * msg,
                           size_t n, uint8_t out[32]);

        /** @brief HKDF-SHA256 Expand only
         * (docs/torspec/spec/tor-spec/setting-circuit-keys.md#kdf-rfc5869).
         * @param prk The pseudorandom key (in).
         * @param plen Its size (in).
         * @param info Context (in).
         * @param ilen Its size (in).
         * @param out The expanded key material (out).
         * @param outlen Its size (in).
         * @warning Implements only the HKDF Expand step (RFC 5869). The
         * caller must perform Extract first (via hmac_sha256) before calling
         * this function.
         * @return 0 on success; -1 on failure. */
        int (*hkdf_sha256_expand)(const uint8_t * prk, size_t plen,
                                  const uint8_t * info, size_t ilen,
                                  uint8_t * out, size_t outlen);

        /** @brief Start an incremental digest.
         * @param algo TORMIN_HASH_SHA1 or TORMIN_HASH_SHA3_256 (in).
         * @return The context handle, or NULL if it could not be made. */
        void * (*md_new)(int algo);

        /** @brief Append m/n (in) to the running context.
         * @param ctx Context (in/out).
         * @param msg Message (in).
         * @param n Its size (in).
         * @return 0 on success; -1 on failure. */
        int (*md_update)(void * ctx, const void * msg, size_t n);

        /** @brief Finalize the digest into out; the run ends here - use md_now
         * or md_clone to read without ending it.
         * @param ctx The digest context (in/out: consumed by the finalize, NOT
         *            released - md_free releases it).
         * @param out Destination (out: 20 or 32 bytes, per the algo given to
         *            md_new).
         * @param cap Its size (in; at least the digest length).
         * @return 0 digest written; -1 cap is too short or the finalize
         * failed. */
        int (*md_final)(void * ctx, uint8_t * out, size_t cap);

        /** @brief Read the running digest into out without ending it: further
         * md_update calls keep extending the same run.
         * @param ctx The digest context (in: the original is left as it was).
         * @param out Destination (out: 20 or 32 bytes, per the algo given to
         *            md_new).
         * @param cap Its size (in; at least the digest length).
         * @return 0 digest written; -1 the internal copy failed, cap is too
         * short or the finalize failed. */
        int (*md_now)(void * ctx, uint8_t * out, size_t cap);

        /** @brief Copy of a live context.
         * @param ctx Context (in).
         * @return The clone, or NULL on failure. */
        void * (*md_clone)(const void * ctx);

        /** @brief Release the context.
         * @param ctx Context (in; may be NULL). */
        void (*md_free)(void * ctx);

        /** @brief AES-CTR keystream. keylen 16 or 32; zero initial counter.
         * @param key Key (in: keylen bytes).
         * @param keylen Key size (in).
         * @return The stream, or NULL on failure. */
        void * (*aes_new)(const uint8_t * key, int keylen);

        /** @brief Crypt input (in: n bytes at src) through the stream (the
         * keystream advances) into out.
         * @param ctx Cipher stream (in/out).
         * @param src Input (in).
         * @param n Count (in).
         * @param out Destination (out).
         * @return 0 on success; -1 on failure. */
        int (*aes_crypt)(void * ctx, const uint8_t * src, size_t n,
                         uint8_t * out);

        /** @brief Release the stream.
         * @param ctx Cipher stream (in; may be NULL). */
        void (*aes_free)(void * ctx);

        /** @brief One-shot AES-256-CTR with an explicit counter block.
         * @param key Key (in: 32 bytes).
         * @param ctr Counter block (in: 16 bytes).
         * @param out Destination (out).
         * @param src Input (in).
         * @param n Count (in).
         * @return 0 on success; -1 on failure. */
        int (*aes256_ctr_iv)(const uint8_t key[32], const uint8_t ctr[16],
                             uint8_t * out, const uint8_t * src, size_t n);

        /** @brief X25519 key generation
         * (docs/torspec/spec/tor-spec/preliminaries.md#ciphers).
         * @param priv Private key (out: 32 bytes).
         * @param pub Public key (out: 32 bytes).
         * @return 0 on success; -1 on failure. */
        int (*x25519_keygen)(uint8_t priv[32], uint8_t pub[32]);

        /** @brief X25519 shared secret: out = priv * pub.
         * @param out Shared secret (out: 32 bytes).
         * @param priv Private key (in: 32 bytes).
         * @param pub Public key (in: 32 bytes).
         * @return 0 on success; -1 on failure (out is undefined). */
        int (*x25519)(uint8_t out[32], const uint8_t priv[32],
                      const uint8_t pub[32]);

        /** @brief Ed25519 key generation over a 32-byte seed + public key
         * (docs/torspec/spec/rend-spec/deriving-keys.md).
         * @param seed Seed (out: 32 bytes).
         * @param pub Public key (out: 32 bytes).
         * @return 0 on success; -1 on failure. */
        int (*ed25519_keygen)(uint8_t seed[32], uint8_t pub[32]);

        /** @brief Ed25519 signature.
         * @param seed Seed (in).
         * @param pub Public key (in).
         * @param msg Message (in).
         * @param n Its size (in).
         * @param sig Signature (out: 64 bytes).
         * @return 0 on success; -1 on failure. */
        int (*ed25519_sign)(const uint8_t seed[32], const uint8_t pub[32],
                            const void * msg, size_t n, uint8_t sig[64]);

        /** @brief Ed25519 verify.
         * @param pub Public key (in: 32 bytes).
         * @param msg Message (in).
         * @param n Its size (in).
         * @param sig Signature (in: 64 bytes).
         * @return 0 valid; -1 rejected or malformed. */
        int (*ed25519_verify)(const uint8_t pub[32], const void * msg, size_t n,
                              const uint8_t sig[64]);

        /** @brief RSA PKCS#1 v1.5 verify over a DER RSAPublicKey.
         * @param hash_alg Which digest was signed: TORMIN_HASH_SHA1 or
         *                 TORMIN_HASH_SHA256 (in).
         * @param der Public key (in).
         * @param dlen Its size (in).
         * @param msg Message (in).
         * @param n Its size (in).
         * @param sig Signature (in).
         * @param slen Its size (in).
         * @return 0 valid; -1 rejected or malformed.
         * @par Spec
         * - docs/torspec/spec/tor-spec/preliminaries.md#rsa-digest */
        int (*rsa_verify)(int hash_alg, const uint8_t * der, size_t dlen,
                          const void * msg, size_t n, const uint8_t * sig,
                          size_t slen);

        /** @brief Ed25519 torsion-free check for onion services: 1 torsion-free
         * (docs/torspec/spec/rend-spec/deriving-keys.md#addr-validation).
         * @param pub Public key (in: 32 bytes).
         * @return 1 torsion-free; 0 carries torsion; -1 the encoding did not
         * decode or a group step failed. */
        int (*ed25519_no_torsion)(const uint8_t pub[32]);

        /** @brief Ed25519 blinding: blinded [h](s*B) point encode
         * (docs/torspec/spec/rend-spec/keyblinding-scheme.md#scheme).
         * @param pub Public key (in: 32 bytes).
         * @param scalar Secret scalar (in: exactly 32 bytes, little-endian;
         *               slen is ignored).
         * @param slen Its size (in; ignored - exactly 32 bytes are always read
         *             from scalar).
         * @param out The blinded key (out: 32 bytes).
         * @return 0 on success; -1 on failure. */
        int (*ed25519_blind)(const uint8_t pub[32], const uint8_t * scalar,
                             size_t slen, uint8_t out[32]);
    } tormin_crypto;

    /** @brief TLS sessions
     * (docs/torspec/spec/tor-spec/negotiating-channels.md), transport-handle
     * based.
     *
     * tls is the session (in/out unless a member says otherwise). */
    typedef struct tormin_tls
    {
        /** @brief Reusable client context (alpn/ciphers per spec).
         * @return The context, or NULL on failure. */
        void * (*ctx_client)(void);

        /** @brief Server context with a fresh self-signed cert; DER heap OUT.
         * @param der The certificate (out; allocated on the OpenSSL heap -
         *            release it with OPENSSL_free(), not free(); may be NULL to
         *            skip the export).
         * @param len Its size (out; written only when der is non-NULL and the
         *            export succeeds).
         * @return The context, or NULL on failure.
         * @note The DER in *der is owned by the caller and must be released
         * with OPENSSL_free() when no longer needed. ctx_free frees only the
         * context, never the DER; the caller may copy the DER before calling
         * ctx_free if it needs to keep it. */
        void * (*ctx_server_selfsigned)(uint8_t ** der, size_t * len);

        /** @brief Release a context made above.
         * @param ctx The context (in; may be NULL). */
        void (*ctx_free)(void * ctx);

        /** @brief Wrap a transport handle as client (sni may be NULL) or
         * server.
         * @param ctx A context from above (in).
         * @param sock The transport handle (in).
         * @param is_server 1 server side, 0 client (in).
         * @param sni The peer name to advertise (in; may be NULL).
         * @return The session, or NULL on failure. */
        void * (*session)(void * ctx, tormin_handle sock, int is_server,
                          const char * sni);

        /** @brief Advance the handshake; call while state() == 1.
         * @param tls The session (in/out).
         * @return 0 complete; 1 still pending (call again); -1 failed, or
         * the session had already failed. */
        int (*handshake)(void * tls);

        /** @brief Handshake state.
         * @param tls The session (in).
         * @return 1 pending, 0 complete, -1 error. */
        int (*state)(void * tls);

        /** @brief Negotiated protocol name (e.g. "TLSv1.3").
         * @param tls The session (in).
         * @return Static text naming the negotiated protocol after the
         * handshake, or the method's protocol name before the handshake; not
         * NULL on a live session. */
        const char * (*version)(void * tls);

        /** @brief Encrypt and hand n application bytes to the session, as far
         * as the socket takes.
         * @param tls The session (in/out).
         * @param data Bytes to send (in: n of them).
         * @param n Count (in).
         * @return Bytes accepted (> 0; may be less than n, and the caller
         * offers the remainder again), 0 nothing accepted for now - retry
         * the same bytes later (the seam reports TM_TLS_AGAIN), -1 error. A
         * pending handshake answers 0; a failed one, -1. */
        int (*write)(void * tls, const void * data, size_t n);

        /** @brief Decrypt into buf whatever application bytes are available, at
         * most cap of them.
         * @param tls The session (in/out).
         * @param buf Destination (out).
         * @param cap Its size (in).
         * @return Bytes delivered (> 0; a count below cap means no more
         * plaintext is buffered now, which is how the seam stops draining),
         * 0 none available - retry (TM_TLS_AGAIN at the seam), -1 any
         * failure including a closed session: there is no separate
         * end-of-file code. */
        int (*read)(void * tls, void * buf, int cap);

        /** @brief Peer certificate.
         * @param tls The session (in).
         * @param len Its size (out).
         * @return The DER (owned by the session, valid until the session is
         * freed), or NULL with no peer. */
        const uint8_t * (*peer_der)(void * tls, size_t * len);

        /** @brief TLS key material exporter.
         * docs/torspec/spec/tor-spec/negotiating-channels.md
         * works for TLS1.2 PRF and TLS1.3 exporter alike.
         * @param tls The session (in).
         * @param label The exporter label (in).
         * @param ctx The context string (in; may be NULL/0).
         * @param clen Its size (in).
         * @param want Bytes wanted (in).
         * @param out Destination (out).
         * @return 0 material written; -1 the export failed, including a call
         * before the handshake completed. */
        int (*exporter)(void * tls, const char * label, const uint8_t * ctx,
                        size_t clen, size_t want, uint8_t * out);

        /** @brief Close the session and release it.
         * @param tls The session (in; not used afterwards). */
        void (*free)(void * tls);
    } tormin_tls;

    /** @brief The five backend tables, in one bundle.
     *
     * Every member is REQUIRED (tormin_set_interfaces rejects a NULL one); the
     * library keeps the pointers, so the tables must outlive every call made
     * through them. */
    typedef struct tormin_interfaces
    {
        const tormin_transport * transport; /**< Network transport. */
        const tormin_clock *     clock;     /**< Time. */
        const tormin_store *     store;     /**< Key/value document storage. */
        const tormin_crypto *    crypto;    /**< Cryptographic primitives. */
        const tormin_tls *       tls;       /**< TLS sessions. */
    } tormin_interfaces;

    /** @brief Register the backend tables before any other call.
     *
     * All five are REQUIRED. Re-registering the same complete bundle is
     * idempotent.
     * @param backends The bundle (in; kept by pointer, must outlive the calls).
     * @return 0 on success; -1 if the bundle or any required table is NULL. */
    int tormin_set_interfaces (const tormin_interfaces * backends);

    /** @brief Reference bundle (winsock, files, win clock, OpenSSL crypto+TLS);
     * present when the reference backend objects are linked. */
    extern const tormin_interfaces tormin_interfaces_reference;

    /** @name Individual reference tables, for embedders that mix and match. */
    /** @{ */
    extern const tormin_transport tormin_transport_winsock;
    extern const tormin_clock     tormin_clock_windows;
    extern const tormin_store     tormin_store_fs;
    extern const tormin_crypto    tormin_crypto_openssl;
    extern const tormin_tls       tormin_tls_openssl;
    /** @} */

#ifdef __cplusplus
}
#endif
#endif /* TORMIN_H */
