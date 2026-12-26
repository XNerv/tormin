/**
 * @file
 * @brief tormin - a minimal Tor client library.
 *
 * Specification paths beginning spec/ are relative to docs/torspec/.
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
 * - Unless a declaration states otherwise, status-style calls return 0 on
 *   success and -1 on failure; pointer-returning calls return a handle or
 *   NULL. Query and callback contracts define their own return values.
 *   Consult tormin_last_error() for a cause recorded by the client.
 * - timeout_ms is a millisecond budget with the scope stated by each
 *   declaration; it is not necessarily a hard bound on every internal phase.
 * - Opaque client, stream, and rendezvous handles must not be dereferenced or
 *   copied.
 * - Handle release follows a pattern: _free on the root handle (tormin),
 *   _close on network resources (tormin_stream, tormin_onion), and _destroy
 *   on the circuit (tormin_destroy_circuit). _destroy keeps the handle and
 *   allows later reconstruction, while _close/_free release the handle.
 * - The library does all work on the calling thread and spawns no threads;
 *   drive each client from a single thread.
 * - The public client API uses int for lengths (len/cap/n) for compatibility
 *   with Winsock sockets. Section 2 callbacks use the types in their
 *   prototypes; socket send/recv and TLS read capacities are int, while store
 *   payload sizes and most crypto/TLS byte counts are size_t. Negative length
 *   or capacity arguments are rejected where documented.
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
 * @endcode
 */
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

    /**
     * @brief An opaque client instance.
     *
     * Created by tormin_new(), released by tormin_free(). Not copyable; one
     * instance owns one circuit and the streams on it.
     */
    typedef struct tormin tormin;

    /**
     * @brief One stream on its client's circuit.
     *
     * Created by tormin_connect() or tormin_onion_connect(); released by
     * tormin_stream_close().
     */
    typedef struct tormin_stream tormin_stream;

    /**
     * @brief One rendezvous with a v3 onion service.
     *
     * Created by tormin_onion_open(); released by tormin_onion_close().
     * The client is borrowed and must outlive the rendezvous.
     */
    typedef struct tormin_onion tormin_onion;

    /* ---- library lifecycle ---- */

    /**
     * @brief Initialize the transport backend only (no crypto provider
     * initialization is done here).
     * @return 0 on success; -1 if no transport is registered or its init
     * failed.
     * @see tormin_set_interfaces().
     */
    int tormin_init (void);

    /**
     * @brief No-op teardown hook: there is nothing to release.
     * @note tormin_init() only calls the transport init. tormin_cleanup() does
     * nothing for every backend; in particular, the reference transport keeps
     * its Winsock startup state for the life of the process.
     */
    void tormin_cleanup (void);

    /**
     * @brief Version string of this library, e.g. "tormin 0.2".
     * @return A static string, valid for the life of the process. Never NULL.
     */
    const char * tormin_version (void);

    /* ---- diagnostics ---- */

/**
 * @brief Errors only (ERROR lines still print).
 */
#define TORMIN_LOG_SILENT 0

/**
 * @brief Errors and warnings (not the default; the default floor is 2).
 */
#define TORMIN_LOG_NOTICE 1

/**
 * @brief Errors, warnings and notices (the default floor).
 */
#define TORMIN_LOG_VERBOSE 2

/**
 * @brief Errors, warnings, notices and debug protocol trace.
 */
#define TORMIN_LOG_DEBUG 3

    /*
     * Trace stream bitmasks for tormin_set_trace().
     */
/**
 * @brief Cell-level trace.
 */
#define TORMIN_TRACE_CELLS 1
/**
 * @brief Wire-level trace.
 */
#define TORMIN_TRACE_WIRE 2

    /**
     * @brief Set the verbosity floor.
     * @param level A TORMIN_LOG_* value (in).
     */
    void tormin_set_log_level (int level);

    /**
     * @brief Turn trace streams on.
     * @param bits A TORMIN_TRACE_* mask (in); ORed into the current selection,
     * never cleared from here.
     * @note There is no API to clear trace bits once set; restart the process
     * to reset the selection.
     */
    void tormin_set_trace (int bits);

    /* ---- client instance ---- */

    /**
     * @brief Create a new client instance.
     *
     * Allocates the handle; touches nothing on the network.
     * @return The handle, or NULL if either allocation fails.
     */
    tormin * tormin_new (void);

    /**
     * @brief Close the circuit and release everything the instance owns.
     * @param client Client handle to release (in; NULL is ignored; invalid
     *               afterwards).
     */
    void tormin_free (tormin * client);

    /**
     * @brief Directory bootstrap: authority key-certs and a signature-verified
     * consensus. Referenced microdescriptors are fetched on demand.
     *
     * Idempotent: a second call on an already-booted client returns 0 without
     * re-fetching.
     * @param client Client handle (in/out; NULL returns -1).
     * @param timeout_ms Consensus-fetch budget (in); values <= 0 select the
     *                   internal 240000 ms default. Authority-key loading is
     *                   not bounded by this argument.
     * @return 0 on success (also 0 when already booted); -1 on failure
     * (use tormin_last_error() for a cause recorded by the client).
     * @see tormin_build_circuit().
     */
    int tormin_bootstrap (tormin * client, int timeout_ms);

    /**
     * @brief Build a three-hop circuit (guard, middle, exit) able to carry
     * streams to want_port.
     *
     * Retries internally; an attempt already started may run past timeout_ms.
     * want_port 0 means no exit-port filter. Bootstraps on demand.
     * @param client Client handle (in/out; NULL returns -1; bootstraps on
     *               demand).
     * @param want_port The port a stream will need (in; 0 = no port filter).
     * @param timeout_ms Circuit-build budget (in); the on-demand bootstrap is
     *                   given max(timeout_ms, 30000), and the build deadline
     *                   is not a hard bound on an in-flight attempt.
     * @return 0 when the circuit is up; -1 on failure (consult
     * tormin_last_error() for a recorded cause).
     * @see tormin_bootstrap().
     */
    int tormin_build_circuit (tormin * client, uint16_t want_port,
                              int timeout_ms);

    /**
     * @brief Report whether a live circuit is established.
     *
     * An already-up circuit is pumped once; pending cells may be consumed,
     * and a pump failure reads as not ready.
     * @param client Client handle (in/out; NULL reads as not ready).
     * @return 1 if a live circuit is established, else 0.
     */
    int tormin_is_ready (const tormin * client);

    /**
     * @brief Tear the current circuit down (it is also rebuilt on demand).
     * @param client Client handle (in/out; NULL is ignored).
     */
    void tormin_destroy_circuit (tormin * client);

    /* ---- streams ---- */

    /**
     * @brief Open a stream to host:port through the exit.
     *
     * host may be a dotted IPv4 (sent directly) or a hostname (resolved by the
     * exit). Builds a circuit on demand.
     * @param client Client handle (in/out; NULL returns NULL; builds a circuit
     *               on demand).
     * @param host The NUL-terminated target (in; NULL returns NULL).
     * @param port Destination port (in).
     * @param timeout_ms Budget passed to the on-demand build and stream-open
     *                   phases (in).
     * @return The stream, or NULL on failure; use tormin_last_error() for a
     *         cause recorded by the client.
     * @see tormin_onion_connect().
     */
    tormin_stream * tormin_connect (tormin * client, const char * host,
                                    uint16_t port, int timeout_ms);

    /**
     * @brief Write bytes to a stream.
     * @param stream Stream (in/out; NULL returns -1).
     * @param data Bytes to send (in; len bytes at data; may be NULL when len
     *             is 0).
     * @param len Count (in; a negative len fails).
     * @param written Bytes accepted (out; may be NULL; left unchanged for an
     *                early argument failure).
     * @param timeout_ms Flow-control or packing wait budget (in; the regular
     *                   stream checks it between chunks and while stalled).
     * @return 0 when all len bytes were accepted, or when the regular-stream
     *         deadline expires after a chunk is accepted (then *written can be
     *         less than len); -1 on failure or timeout waiting for
     *         flow-control capacity. The onion-stream variant instead returns
     *         -1 on a packing timeout. After a dispatched failure, *written
     *         reports progress made when written is non-NULL.
     */
    int tormin_stream_write (tormin_stream * stream, const void * data, int len,
                             int * written, int timeout_ms);

    /**
     * @brief Read up to cap bytes from a stream.
     *
     * A return of 0 with *n > 0 delivers data. A return of 0 with *n == 0
     * means the peer closed (END received) after the receive buffer drained,
     * or an onion stream was marked dead after its buffer drained; it can also
     * mean a zero-cap read while data remains buffered.
     * @param stream Stream (in/out; NULL returns -1).
     * @param buf Destination (out; must be valid when cap is nonzero).
     * @param cap Its size (in; negative values fail; zero copies no data and
     *            can return 0 with *n == 0 while data remains buffered).
     * @param n Bytes delivered (out; may be NULL; set to 0 after a dispatched
     *          call, including failure; early argument failures leave it
     *          unchanged).
     * @param timeout_ms Wait budget (in).
     * @return 0 with data delivered, at peer close, or for a zero-cap read with
     *         buffered data; an onion stream marked dead also returns 0 with
     *         *n == 0 after its buffer drains. -1 on timeout, pump failure, or
     *         a dead/missing circuit while the stream is still active. There is
     *         no clean-timeout 0 and no retry-budget distinction, and a timeout
     *         does not set tormin_last_error().
     */
    int tormin_stream_read (tormin_stream * stream, void * buf, int cap,
                            int * n, int timeout_ms);

    /**
     * @brief Send END when the stream and circuit are still open, and release
     * the handle.
     * @param stream Stream to release (in; NULL is ignored; invalid
     *               afterwards).
     * @see tormin_onion_connect().
     */
    void tormin_stream_close (tormin_stream * stream);

    /* ---- directory lookups through the circuit ---- */

    /**
     * @brief Resolve host to a dotted-quad string via the exit.
     *
     * Builds a circuit on demand. out_cap must be >= 16.
     * @param client Client handle (in/out; NULL returns -1; builds a circuit
     *               on demand).
     * @param host The name (in; NULL returns -1).
     * @param out The dotted-quad destination (out; NULL returns -1).
     * @param out_cap Its size (in; must be at least 16).
     * @param timeout_ms Budget passed to the on-demand build and lookup (in).
     * @return 0 on success; -1 on failure; use tormin_last_error() for a
     *         cause recorded by the client.
     * @see tormin_resolve_reverse().
     */
    int tormin_resolve (tormin * client, const char * host, char * out,
                        int out_cap, int timeout_ms);

    /**
     * @brief Reverse lookup (in-addr.arpa) of a dotted-quad.
     *
     * Builds a circuit on demand. out_cap must be >= 32; a returned name longer
     * than out_cap - 1 fails.
     * @param client Client handle (in/out; NULL returns -1; builds a circuit
     *               on demand).
     * @param ipv4 The dotted-quad address to map (in; NULL returns -1).
     * @param out The NUL-terminated name destination (out; NULL returns -1).
     * @param out_cap Its size (in; must be at least 32).
     * @param timeout_ms Budget passed to the on-demand build and lookup (in).
     * @return 0 on success; -1 on failure; use tormin_last_error() for a
     *         cause recorded by the client.
     * @see tormin_resolve().
     */
    int tormin_resolve_reverse (tormin * client, const char * ipv4, char * out,
                                int out_cap, int timeout_ms);

    /* ---- convenience front-ends ---- */

    /**
     * @brief Blocking HTTP/1.0 GET over a fresh stream.
     *
     * When a header terminator is present, buf receives the response body with
     * headers stripped; otherwise the received bytes are left in buf. After a
     * response is read, the buffer is NUL-terminated and retains at most
     * buf_cap - 1 response bytes; filling it stops the read loop and can
     * truncate the response. On the transport/response path, *status receives
     * the parsed HTTP code, or 0 when unavailable.
     * @param client Client handle (in/out; NULL returns -1).
     * @param url An http:// URL (in; must start with "http://"; NULL returns
     *            -1).
     * @param buf Response destination (out; NULL or buf_cap < 1 returns -1).
     * @param buf_cap Destination capacity in bytes (in).
     * @param status HTTP status (out; may be NULL; set to 0 on transport
     *               failure and to the parsed code when available).
     * @param timeout_ms Budget passed to connect, write, and each read phase
     *                   (in), not a single hard whole-call deadline.
     * @return 0 only for a parsed 2xx status; -1 on URL, transport, response,
     *         or non-2xx failure. Use tormin_last_error() for a recorded cause.
     */
    int tormin_http_get (tormin * client, const char * url, char * buf,
                         int buf_cap, int * status, int timeout_ms);

    /**
     * @brief Serve SOCKS5 (CONNECT, RESOLVE extensions) on addr:port in a
     * blocking loop until the serving loop reports an error. Blocks.
     * @param client Client handle (in/out; NULL returns -1; it owns the
     *               circuits this serves).
     * @param addr The dotted-quad bind address (in; NULL returns -1).
     * @param port The listen port (in; 0 = ephemeral).
     * @return 0 when the serve loop terminates after an accept error; -1 on
     *         NULL client or addr, bind failure, or allocation failure.
     * @warning Blocks the calling thread until the serving loop reports an
     * error; no SIGINT handler is installed, so a console SIGINT uses the
     * process default action instead of returning. While serving SOCKS, the
     * same client handle must not be used for other API calls (the library
     * creates no threads); use a separate instance for concurrent work.
     * @note Listener readability failures are converted to a retry result by
     *       the serving step; only an accept error terminates the loop.
     */
    int tormin_serve_socks (tormin * client, const char * addr, uint16_t port);

    /* ---- v3 onion services (client side) ---- */

    /**
     * @brief Connect to a v3 onion service.
     *
     * @par Pipeline
     * 1. Fetch - resolve the descriptor ANONYMOUSLY over dedicated three-hop
     * BEGIN_DIR circuits (single-hop requests are refused by the network;
     * ADR-012 decision 1,
     * spec/tor-spec/opening-streams.md#opening-a-directory-stream,
     * spec/rend-spec/deriving-keys.md).
     * 2. Decrypt - decrypt both descriptor layers.
     * 3. Rendezvous - establish a rendezvous circuit
     * (spec/rend-spec/rendezvous-protocol.md#EST_REND_POINT).
     * 4. Intro - introduce via an introduction circuit
     * (spec/rend-spec/introduction-protocol.md#SEND_INTRO1).
     * 5. Handshake - finish the hs-ntor handshake
     * (spec/rend-spec/rendezvous-protocol.md#JOIN_REND).
     *
     * The pipeline budget is separate from the on-demand bootstrap, which is
     * given max(timeout_ms, 30000); internal fetch deadlines may shorten it.
     * @param client Client handle (in/out; NULL returns NULL; bootstraps on
     *               demand; borrowed by the returned rendezvous).
     * @param onion_addr_with_dotonion Service address (in; 56 base32 characters
     *                                in either case, with an optional exact
     *                                lowercase ".onion" suffix; NULL returns
     *                                NULL).
     * @param timeout_ms Pipeline budget (in; <= 0 selects the internal 60 s
     *                   default; the bootstrap uses max(timeout_ms, 30000)).
     * @return The rendezvous, or NULL on failure. For pipeline failures,
     *         tormin_last_error() records the stage and reason when available.
     */
    tormin_onion * tormin_onion_open (tormin *     client,
                                      const char * onion_addr_with_dotonion,
                                      int          timeout_ms);

    /**
     * @brief Close all circuits of this rendezvous and release the handle.
     * @param rend The rendezvous to release (in; NULL is accepted; invalid
     *             afterwards). The client is not released; streams on this
     *             rendezvous are also invalidated.
     * @return 0 always, including when rend is NULL.
     * @see tormin_onion_open().
     */
    int tormin_onion_close (tormin_onion * rend);

    /**
     * @brief Open a stream to the service on port.
     *
     * BEGIN ":<port>" with an empty target address on the joined rendezvous
     * circuit (spec/rend-spec/managing-streams.md#send-begin). The
     * returned handle works with tormin_stream_read/write/close.
     * @param rend The rendezvous (in/out; NULL returns NULL).
     * @param port The service port (in).
     * @param timeout_ms Budget to wait for CONNECTED (in; <= 0 selects the
     *                   built-in 60 s default).
     * @return The stream, or NULL on failure; for a live rendezvous,
     *         tormin_last_error() on its client may contain the reason.
     * @see tormin_connect().
     */
    tormin_stream * tormin_onion_connect (tormin_onion * rend, uint16_t port,
                                          int timeout_ms);

    /**
     * @brief Canonical service id: 56 base32 characters + ".onion"
     * (spec/rend-spec/encoding-onion-addresses.md).
     * @param rend The rendezvous (in; NULL gives NULL).
     * @return Borrowed, lowercase per-handle text, valid until
     *         tormin_onion_close(); do not free it. NULL when rend is NULL;
     *         never NULL on a live handle.
     */
    const char * tormin_onion_service_id (const tormin_onion * rend);

    /* ---- errors ---- */

    /**
     * @brief Last error message recorded for a client.
     * @param client Client handle (in; NULL gives NULL).
     * @return The recorded message, or NULL when no failure has been
     * recorded yet. A recorded message is not cleared by later successful
     * calls; its contents are overwritten only by the next recorded failure.
     * The pointer is borrowed from client and is invalid after
     * tormin_free(client); do not free it.
     */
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

    /**
     * @brief An opaque transport handle; 0 means invalid.
     */
    typedef uintptr_t tormin_handle;

    /**
     * @brief Network transport: nonblocking TCP over IPv4 dotted literals.
     */
    typedef struct tormin_transport
    {
        /**
         * @brief Startup (socket library init). Idempotent.
         * @return 0 on success; -1 fails.
         */
        int (*init)(void);

        /**
         * @brief Start a nonblocking connect.
         * @param out The new handle (out; required; written only on 1 or 0).
         * @param addr Dotted-quad text (in; NULL, fewer than four octets, or an
         *             octet above 255 fails). The reference parser accepts
         *             trailing text and sscanf-style signs and whitespace.
         * @param port The peer port in host byte order (in).
         * @return 1 connected already, 0 in progress, -1 error.
         */
        int (*dial)(tormin_handle * out, const char * addr, uint16_t port);

        /**
         * @brief Poll a connect started with 0.
         * @param sock The handle from dial (in).
         * @return 0 still connecting, 1 ok, -1 failed.
         */
        int (*dial_poll)(tormin_handle sock);

        /**
         * @brief Bind+listen on addr:port (port 0 = ephemeral; addr NULL =
         * loopback).
         * @param addr The endpoint (in).
         * @param port The endpoint (in).
         * @param bound The port actually taken (out; may be NULL).
         * @return The listener handle, or 0 on error.
         */
        tormin_handle (*listen)(const char * addr, uint16_t port,
                                uint16_t * bound);

        /**
         * @brief Nonblocking accept.
         * @param listener The socket to take from (in).
         * @param out The peer handle (out; required; written only on 1).
         * @param peer_ip_be The peer address (out; may be NULL). Uses the same
         *                   convention as dotted-quad parsing: the first octet
         *                   is the low byte.
         * @param peer_port The peer port (out; may be NULL).
         * @return 1 accepted (handle filled, and peer fields filled when
         * non-NULL), 0 nothing pending, -1 error.
         */
        int (*accept)(tormin_handle listener, tormin_handle * out,
                      uint32_t * peer_ip_be, uint16_t * peer_port);

        /**
         * @brief Wait readable.
         * @param sock The handle (in).
         * @param timeout_ms The whole-wait budget (in; < 0 waits indefinitely,
         *                   with no timeout).
         * @return 1 yes, 0 timeout, -1 error.
         */
        int (*readable)(tormin_handle sock, int timeout_ms);

        /**
         * @brief Write.
         * @param sock The handle (in).
         * @param buf Bytes to send (in).
         * @param len Count (in).
         * @return Bytes accepted (> 0), 0 would block, -1 error.
         */
        int (*send)(tormin_handle sock, const void * buf, int len);

        /**
         * @brief Read.
         * @param sock The handle (in).
         * @param buf Destination (out).
         * @param cap Its size (in).
         * @return Bytes delivered (> 0), 0 would-block, -1 error, -2 peer
         * closed (orderly EOF).
         */
        int (*recv)(tormin_handle sock, void * buf, int cap);

        /**
         * @brief Close and release the handle.
         * @param sock The handle to close (in; 0 is ignored; not used again
         *             afterwards).
         */
        void (*close)(tormin_handle sock);

        /**
         * @brief OPTIONAL escape hatch: the underlying OS socket as an int,
         * for TLS backends that attach file descriptors. The callback may be
         * NULL when this escape hatch is not used.
         * @param sock The handle (in).
         * @return The handle value cast to int; 0 for handle 0. The reference
         *         implementation has no separate error return; the cast can
         *         truncate a SOCKET value that is wider than int.
         */
        int (*native)(tormin_handle sock);
    } tormin_transport;

    /**
     * @brief Time. All callbacks are no-argument except sleep_ms.
     */
    typedef struct tormin_clock
    {
        /**
         * @brief Monotonic clock, milliseconds.
         * @return Milliseconds from an unspecified origin; only differences
         *         mean anything. The reference implementation does not check
         *         QueryPerformanceCounter() or
         *         QueryPerformanceFrequency() failures.
         */
        int64_t (*now_ms)(void);

        /**
         * @brief Wall clock, ms since the Unix epoch.
         * @return Milliseconds since 1970-01-01 (the reference
         * implementation reads a 100 ns clock and has no failure path).
         */
        int64_t (*wall_ms)(void);

        /**
         * @brief Sleep.
         * @param millis Milliseconds (in; <= 0 returns immediately).
         */
        void (*sleep_ms)(int millis);
    } tormin_clock;

    /**
     * @brief Key/value document storage (directory caches; survive restarts).
     */
    typedef struct tormin_store
    {
        /**
         * @brief Persist data under name.
         * @param name The document key (in; borrowed for the call).
         * @param data The payload (in; len bytes at data; borrowed for the
         *             call).
         * @param len Its size (in).
         * @return 0 on success; -1 error.
         */
        int (*put)(const char * name, const void * data, size_t len);

        /**
         * @brief Load name.
         * @param name The key (in).
         * @param data The payload (out; required; allocated with malloc on
         *             success and released by the caller with free()).
         * @param len Its size (out; required; written only on success).
         * @return 0 on success (malloc OUT); -1 absent or error. On failure,
         *         the output values are not written by the reference backend.
         */
        int (*get)(const char * name, void ** data, size_t * len);

        /**
         * @brief OPTIONAL relocate storage root. The callback may be NULL when
         * relocation is not used.
         * @param dir The new root (in; may be NULL). NULL or an empty string
         *            keeps the current root and never resets to the backend
         *            default.
         */
        void (*set_dir)(const char * dir);
    } tormin_store;

    /*
     * Hash algorithm selectors for the crypto callbacks.
     */
/**
 * @brief SHA-1 (20-byte digest).
 */
#define TORMIN_HASH_SHA1 0
/**
 * @brief SHA-256 (32-byte digest).
 */
#define TORMIN_HASH_SHA256 1
/**
 * @brief SHA3-256 (32-byte digest; md_new only).
 */
#define TORMIN_HASH_SHA3_256 2

    /**
     * @brief Cryptographic primitives, byte-level
     * (spec/tor-spec/preliminaries.md).
     *
     * Everywhere below: msg/n are the message (in: n bytes at msg), out the
     * destination (out), key/pub/priv/sig the key material (roles per member).
     * For callbacks with output buffers, a failure return leaves the output
     * undefined unless the member says otherwise.
     *
     * @par Spec
     * - spec/tor-spec/preliminaries.md: byte-level primitives,
     *   random values, X25519, RSA digests.
     * - spec/tor-spec/setting-circuit-keys.md: HKDF-SHA256.
     * - spec/rend-spec/deriving-keys.md: Ed25519 keys.
     */
    typedef struct tormin_crypto
    {
        /**
         * @brief CSPRNG.
         * @param out Destination (out).
         * @param n Byte count (in).
         * @warning Fail-stop contract: a backend that cannot obtain entropy
         * MUST abort the process; it must never return weak material.
         * There is no return code; failure is fatal by contract.
         * See spec/tor-spec/preliminaries.md#random-values.
         */
        void (*rand)(void * out, size_t n);

        /**
         * @brief SHA-1.
         * @param msg Message (in).
         * @param n Its size (in).
         * @param out Destination (out: 20 bytes).
         * @return 0 on success; -1 on failure.
         * @warning SHA-1 is collision-broken. Use it only where the Tor spec
         * mandates it; prefer SHA-256 or SHA3-256 for security-critical
         * digests.
         */
        int (*sha1)(const void * msg, size_t n, uint8_t out[20]);

        /**
         * @brief SHA-256.
         * @param msg Message (in).
         * @param n Its size (in).
         * @param out Destination (out: 32 bytes).
         * @return 0 on success; -1 on failure.
         */
        int (*sha256)(const void * msg, size_t n, uint8_t out[32]);

        /**
         * @brief SHA3-256.
         * @param msg Message (in).
         * @param n Its size (in).
         * @param out Destination (out: 32 bytes).
         * @return 0 on success; -1 on failure.
         */
        int (*sha3_256)(const void * msg, size_t n, uint8_t out[32]);

        /**
         * @brief SHAKE256 extendable output.
         * @param msg Message (in).
         * @param n Its size (in).
         * @param out Destination (out).
         * @param outlen Destination size (in).
         * @return 0 on success; -1 on failure.
         */
        int (*shake256)(const void * msg, size_t n, uint8_t * out,
                        size_t outlen);

        /**
         * @brief HMAC-SHA256.
         * @param key Key (in: klen bytes).
         * @param klen Key size (in).
         * @param msg Message (in).
         * @param n Its size (in).
         * @param out Destination (out: 32 bytes).
         * @return 0 on success; -1 on failure.
         */
        int (*hmac_sha256)(const uint8_t * key, size_t klen, const void * msg,
                           size_t n, uint8_t out[32]);

        /**
         * @brief HKDF-SHA256 Expand only
         * (spec/tor-spec/setting-circuit-keys.md#kdf-rfc5869).
         * @param prk The pseudorandom key (in).
         * @param plen Its size (in).
         * @param info Context (in).
         * @param ilen Its size (in).
         * @param out The expanded key material (out).
         * @param outlen Its size (in).
         * @return 0 on success; -1 on failure.
         * @warning Implements only the HKDF Expand step (RFC 5869). The
         * caller must perform Extract first (via hmac_sha256) before calling
         * this function.
         */
        int (*hkdf_sha256_expand)(const uint8_t * prk, size_t plen,
                                  const uint8_t * info, size_t ilen,
                                  uint8_t * out, size_t outlen);

        /**
         * @brief Start an incremental digest.
         * @param algo Digest selector (in): TORMIN_HASH_SHA1 or
         *             TORMIN_HASH_SHA3_256. Other values are outside the
         *             interface; the reference backend maps them to SHA3-256.
         * @return The context handle, or NULL if it could not be made. Release
         *         a successful handle with md_free().
         */
        void * (*md_new)(int algo);

        /**
         * @brief Append msg/n (in) to the running context.
         * @param ctx Context (in/out).
         * @param msg Message (in: n bytes; not read when n is 0).
         * @param n Its size (in).
         * @return 0 on success, including a zero-length update with a
         *         registered backend; -1 on failure.
         */
        int (*md_update)(void * ctx, const void * msg, size_t n);

        /**
         * @brief Finalize the digest into out; the run ends here - use md_now
         * or md_clone to read without ending it.
         * @param ctx The digest context (in/out: consumed by the finalize, NOT
         *            released - md_free releases it).
         * @param out Destination (out: 20 or 32 bytes, per the algo given to
         *            md_new).
         * @param cap Its size (in; at least the digest length).
         * @return 0 digest written; -1 cap is too short or the finalize
         * failed.
         */
        int (*md_final)(void * ctx, uint8_t * out, size_t cap);

        /**
         * @brief Read the running digest into out without ending it: further
         * md_update calls keep extending the same run.
         * @param ctx The digest context (in: the original is left as it was).
         * @param out Destination (out: 20 or 32 bytes, per the algo given to
         *            md_new).
         * @param cap Its size (in; at least the digest length).
         * @return 0 digest written; -1 the internal copy failed, cap is too
         * short or the finalize failed.
         */
        int (*md_now)(void * ctx, uint8_t * out, size_t cap);

        /**
         * @brief Copy of a live context.
         * @param ctx Context to copy (in; unchanged).
         * @return The clone, or NULL on failure. Release a successful clone
         *         with md_free().
         */
        void * (*md_clone)(const void * ctx);

        /**
         * @brief Release the context.
         * @param ctx Context (in; may be NULL).
         */
        void (*md_free)(void * ctx);

        /**
         * @brief AES-CTR keystream. keylen 16 or 32; zero initial counter.
         * @param key Key (in: keylen bytes).
         * @param keylen Key size (in; 16 or 32). The reference backend selects
         *               AES-128 for any other value.
         * @return The stream, or NULL on failure. Release a successful stream
         *         with aes_free().
         */
        void * (*aes_new)(const uint8_t * key, int keylen);

        /**
         * @brief Crypt input (in: n bytes at src) through the stream (the
         * keystream advances) into out.
         * @param ctx Cipher stream (in/out).
         * @param src Input (in: n bytes).
         * @param n Count (in).
         * @param out Destination (out: n bytes).
         * @return 0 on success; -1 on failure.
         */
        int (*aes_crypt)(void * ctx, const uint8_t * src, size_t n,
                         uint8_t * out);

        /**
         * @brief Release the stream.
         * @param ctx Cipher stream (in; may be NULL).
         */
        void (*aes_free)(void * ctx);

        /**
         * @brief One-shot AES-256-CTR with an explicit counter block.
         * @param key Key (in: 32 bytes).
         * @param ctr Counter block (in: 16 bytes).
         * @param out Destination (out: n bytes).
         * @param src Input (in: n bytes).
         * @param n Count (in).
         * @return 0 on success; -1 on failure.
         */
        int (*aes256_ctr_iv)(const uint8_t key[32], const uint8_t ctr[16],
                             uint8_t * out, const uint8_t * src, size_t n);

        /**
         * @brief X25519 key generation
         * (spec/tor-spec/preliminaries.md#ciphers).
         * @param priv Private key (out: 32 bytes).
         * @param pub Public key (out: 32 bytes).
         * @return 0 on success; -1 on failure; neither output may be used
         *         after a key-generation failure.
         */
        int (*x25519_keygen)(uint8_t priv[32], uint8_t pub[32]);

        /**
         * @brief X25519 shared secret: out = priv * pub.
         * @param out Shared secret (out: 32 bytes).
         * @param priv Private key (in: 32 bytes).
         * @param pub Public key (in: 32 bytes).
         * @return 0 on success; -1 on failure (out is undefined). The
         *         reference backend rejects an all-zero shared secret as a
         *         derive failure; callers must still apply the protocol's
         *         validation.
         */
        int (*x25519)(uint8_t out[32], const uint8_t priv[32],
                      const uint8_t pub[32]);

        /**
         * @brief Ed25519 key generation over a 32-byte seed + public key
         * (spec/rend-spec/deriving-keys.md).
         * @param seed Seed (out: 32 bytes).
         * @param pub Public key (out: 32 bytes).
         * @return 0 on success; -1 on failure; outputs must not be used after
         *         failure.
         */
        int (*ed25519_keygen)(uint8_t seed[32], uint8_t pub[32]);

        /**
         * @brief Ed25519 signature.
         * @param seed Seed (in: 32 bytes).
         * @param pub Matching public key (in: 32 bytes; accepted for interface
         *            symmetry and not read by the reference backend).
         * @param msg Message (in).
         * @param n Its size (in).
         * @param sig Signature (out: 64 bytes).
         * @return 0 on success; -1 on failure.
         */
        int (*ed25519_sign)(const uint8_t seed[32], const uint8_t pub[32],
                            const void * msg, size_t n, uint8_t sig[64]);

        /**
         * @brief Ed25519 verify.
         * @param pub Public key (in: 32 bytes).
         * @param msg Message (in).
         * @param n Its size (in).
         * @param sig Signature (in: 64 bytes).
         * @return 0 valid; -1 rejected, malformed, or backend failure.
         */
        int (*ed25519_verify)(const uint8_t pub[32], const void * msg, size_t n,
                              const uint8_t sig[64]);

        /**
         * @brief RSA PKCS#1 v1.5 verify over a DER RSAPublicKey.
         *
         * Accepts both DigestInfo-wrapped and legacy raw-digest signatures.
         * @param hash_alg Which digest was signed: TORMIN_HASH_SHA1 or
         *                 TORMIN_HASH_SHA256 (in). The reference backend
         *                 selects SHA-256 for any other value.
         * @param der DER-encoded PKCS#1 RSAPublicKey (in: dlen bytes).
         * @param dlen Its size (in).
         * @param msg Message (in).
         * @param n Its size (in).
         * @param sig Signature (in).
         * @param slen Its size (in).
         * @return 0 valid; -1 rejected, malformed, or backend failure.
         * @par Spec
         * - spec/dir-spec/netdoc.md#signing
         * - spec/tor-spec/preliminaries.md#rsa-digest
         *   (DER key encoding)
         */
        int (*rsa_verify)(int hash_alg, const uint8_t * der, size_t dlen,
                          const void * msg, size_t n, const uint8_t * sig,
                          size_t slen);

        /**
         * @brief Ed25519 torsion-free check for onion services: 1 torsion-free
         * (spec/rend-spec/deriving-keys.md#addr-validation).
         * @param pub Public key (in: 32 bytes).
         * @return 1 torsion-free; 0 carries torsion; -1 the encoding did not
         * decode or a group step failed.
         */
        int (*ed25519_no_torsion)(const uint8_t pub[32]);

        /**
         * @brief Ed25519 blinding: encode scalar * pub as a 32-byte point
         * (spec/rend-spec/keyblinding-scheme.md#scheme).
         * @param pub Public key (in: 32 bytes).
         * @param scalar Blinding scalar (in: exactly 32 bytes, little-endian
         *               and already clamped by the caller; slen is ignored).
         *               The v3 onion-service caller derives this scalar from
         *               public data.
         * @param slen Its size (in; ignored - exactly 32 bytes are always read
         *             from scalar).
         * @param out The blinded key (out: 32 bytes).
         * @return 0 on success; -1 on failure.
         */
        int (*ed25519_blind)(const uint8_t pub[32], const uint8_t * scalar,
                             size_t slen, uint8_t out[32]);
    } tormin_crypto;

    /**
     * @brief TLS sessions
     * (spec/tor-spec/negotiating-channels.md), transport-handle
     * based.
     *
     * tls is the session (in/out unless a member says otherwise).
     */
    typedef struct tormin_tls
    {
        /**
         * @brief Reusable client context.
         * @return The context, or NULL on failure. The caller releases a
         *         successful context with ctx_free().
         */
        void * (*ctx_client)(void);

        /**
         * @brief Server context with a fresh self-signed cert; DER heap OUT.
         * @param der The certificate (out; may be NULL to skip the export).
         *            On successful export, receives OpenSSL-heap bytes that
         *            the caller releases with OPENSSL_free(), not free().
         * @param len Its size (out; required when der is non-NULL and export
         *            is requested; written only when the export succeeds).
         * @return The context, or NULL when context or certificate creation
         *         fails. A DER export failure is not separately reported by
         *         this return value.
         * @note The DER in *der is owned by the caller and must be released
         * with OPENSSL_free() when no longer needed. ctx_free frees only the
         * context, never the DER; the exported DER remains independent of the
         * context lifetime.
         */
        void * (*ctx_server_selfsigned)(uint8_t ** der, size_t * len);

        /**
         * @brief Release a context made above.
         * @param ctx The context (in; may be NULL; invalid afterwards). This
         *            does not release an exported DER certificate.
         */
        void (*ctx_free)(void * ctx);

        /**
         * @brief Wrap a transport handle as client (sni may be NULL) or
         * server.
         * @param ctx A context from above (in; borrowed; it must outlive the
         *            session, which must be freed before ctx_free()).
         * @param sock The transport handle (in; borrowed; not closed by the
         *             session).
         * @param is_server 1 server side, 0 client (in).
         * @param sni The peer name to advertise (in; NULL or empty sends no
         *            SNI; ignored for a server).
         * @return The session, or NULL when session allocation fails. The
         *         reference backend does not detect an SSL_new failure.
         */
        void * (*session)(void * ctx, tormin_handle sock, int is_server,
                          const char * sni);

        /**
         * @brief Advance the handshake; call while state() == 1.
         * @param tls The session (in/out).
         * @return 0 complete; 1 still pending (call again); -1 failed, or
         * the session had already failed.
         */
        int (*handshake)(void * tls);

        /**
         * @brief Handshake state.
         * @param tls The session (in).
         * @return 1 pending, 0 complete, -1 error.
         */
        int (*state)(void * tls);

        /**
         * @brief Negotiated protocol name (e.g. "TLSv1.3").
         * @param tls The session (in).
         * @return Borrowed static text naming the negotiated protocol after the
         * handshake, or the method's protocol name before the handshake; not
         * NULL on a live session; do not free it.
         */
        const char * (*version)(void * tls);

        /**
         * @brief Encrypt and hand n application bytes to the session, as far
         * as the socket takes.
         * @param tls The session (in/out).
         * @param data Bytes to send (in: n of them).
         * @param n Count (in).
         * @return Bytes accepted (> 0; may be less than n, and the caller
         * offers the remainder again), 0 nothing accepted for now - retry
         * the same bytes later (the seam reports TM_TLS_AGAIN), -1 error. A
         * pending handshake answers 0; a failed one, -1.
         */
        int (*write)(void * tls, const void * data, size_t n);

        /**
         * @brief Decrypt into buf whatever application bytes are available, at
         * most cap of them.
         * @param tls The session (in/out).
         * @param buf Destination (out; cap bytes available).
         * @param cap Its size (in).
         * @return Bytes delivered (> 0; a short read does not prove that
         * no more plaintext is buffered), 0 none available for now - retry
         * (TM_TLS_AGAIN at the seam), -1 any failure including a closed
         * session: there is no separate end-of-file code.
         */
        int (*read)(void * tls, void * buf, int cap);

        /**
         * @brief Peer certificate.
         * @param tls The session (in).
         * @param len Its size (out; required; set to 0 when no certificate is
         *            available).
         * @return The DER (borrowed from the session, valid until the session
         *         is freed; do not free it), or NULL with no peer.
         */
        const uint8_t * (*peer_der)(void * tls, size_t * len);

        /**
         * @brief TLS key material exporter.
         * (spec/tor-spec/negotiating-channels.md#Ed25519-SHA256-RFC5705)
         * uses RFC 5705 for TLS 1.2 and RFC 8446 Section 7.5 for TLS 1.3.
         * @param tls The session (in).
         * @param label The NUL-terminated exporter label (in).
         * @param ctx Context bytes (in; may be NULL when clen is 0). The
         *            reference backend does not mix these bytes into the
         *            export.
         * @param clen Context length in bytes (in; ignored by the reference
         *             backend).
         * @param want Bytes wanted (in).
         * @param out Destination (out: want bytes).
         * @return 0 material written; -1 the export failed, including a call
         * before the handshake completed.
         */
        int (*exporter)(void * tls, const char * label, const uint8_t * ctx,
                        size_t clen, size_t want, uint8_t * out);

        /**
         * @brief Close the session and release it.
         * @param tls The session (in; may be NULL; not used afterwards). The
         *            transport socket remains caller-owned.
         */
        void (*free)(void * tls);
    } tormin_tls;

    /**
     * @brief The five backend tables, in one bundle.
     *
     * Every member is REQUIRED (tormin_set_interfaces rejects a NULL one); the
     * library keeps the pointers, so the tables must outlive every call made
     * through them.
     */
    typedef struct tormin_interfaces
    {
        /**
         * @brief Required network transport table (borrowed).
         */
        const tormin_transport * transport;
        /**
         * @brief Required clock table (borrowed).
         */
        const tormin_clock * clock;
        /**
         * @brief Required key/value document storage table (borrowed).
         */
        const tormin_store * store;
        /**
         * @brief Required cryptographic primitives table (borrowed).
         */
        const tormin_crypto * crypto;
        /**
         * @brief Required TLS sessions table (borrowed).
         */
        const tormin_tls * tls;
    } tormin_interfaces;

    /**
     * @brief Register the backend tables before backend-using calls.
     *
     * All five are REQUIRED. Re-registering the same complete bundle is
     * idempotent; a later complete bundle replaces the registered pointer.
     * @param backends The bundle (in; kept by pointer; the bundle and all five
     *                 tables must outlive subsequent calls).
     * @return 0 on success; -1 if the bundle or any required table is NULL.
     */
    int tormin_set_interfaces (const tormin_interfaces * backends);

    /**
     * @brief Platform reference bundle with OpenSSL crypto+TLS;
     * present when the reference backend objects are linked.
     */
    extern const tormin_interfaces tormin_interfaces_reference;

    /**
     * @name Individual reference tables, for embedders that mix and match.
     * @{
     */
    /**
     * @brief Winsock nonblocking TCP transport table.
     */
    extern const tormin_transport tormin_transport_winsock;
    /**
     * @brief Windows QueryPerformanceCounter and FILETIME clock table.
     */
    extern const tormin_clock tormin_clock_windows;
    /**
     * @brief Filesystem-backed key/value store table.
     */
    extern const tormin_store tormin_store_fs;
    /**
     * @brief POSIX nonblocking TCP transport table.
     */
    extern const tormin_transport tormin_transport_posix;
    /**
     * @brief POSIX monotonic/realtime clock table.
     */
    extern const tormin_clock tormin_clock_posix;
    /**
     * @brief POSIX filesystem-backed key/value store table.
     */
    extern const tormin_store tormin_store_posix;
    /**
     * @brief OpenSSL cryptographic primitives table.
     */
    extern const tormin_crypto tormin_crypto_openssl;
    /**
     * @brief OpenSSL TLS sessions table.
     */
    extern const tormin_tls tormin_tls_openssl;
    /**
     * @}
     */

#ifdef __cplusplus
}
#endif
#endif /* TORMIN_H */
