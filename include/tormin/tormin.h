/* tormin - a minimal Tor client library.
 *
 * This is the ONLY public header. Everything else in the tree is internal
 * (headers sit beside each module under sources/tormin/protocol/): wire
 * formats, crypto, directory parsing, path selection. No OpenSSL, no sockets,
 * no protocol structs appear here; C99 types only.
 *
 * Typical use:
 *      tormin_init();
 *      tormin *t = tormin_new();
 *      tormin_bootstrap(t, 120000);
 *      tormin_build_circuit(t, 80, 90000);
 *      tormin_stream *s = tormin_connect(t, "example.com", 80, 30000);
 *      tormin_stream_write(s, req, reqlen, &n, 20000);
 *      while (tormin_stream_read(s, buf, sizeof buf, &n, 25000) == 0 && n)
 * fwrite(buf, 1, n, stdout); tormin_stream_close(s); tormin_free(t);
 * tormin_cleanup();
 */
#ifndef TORMIN_H
#define TORMIN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

    typedef struct tormin tormin; /* opaque client */
    typedef struct tormin_stream
        tormin_stream; /* one stream on its client's circuit */

    /* ---- library lifecycle ---- */

    /* Initialize the library (network stack and crypto providers). Call once
     * before any other function. Returns 0 on success. */
    int tormin_init (void);
    /* Release process-wide resources acquired by tormin_init(). */
    void tormin_cleanup (void);
    /* Version string of this library, e.g. "tormin 0.2". Never NULL. */
    const char * tormin_version (void);

/* Diagnostics. Levels: 0 silent, 1 notices (default), 2 +warnings,
 * 3 +debug protocol trace. Trace selects bitmask streams: CELLS, WIRE. */
#define TORMIN_LOG_SILENT 0
#define TORMIN_LOG_NOTICE 1
#define TORMIN_LOG_VERBOSE 2
#define TORMIN_LOG_DEBUG 3
    void tormin_set_log_level (int level);
#define TORMIN_TRACE_CELLS 1
#define TORMIN_TRACE_WIRE 2
    void tormin_set_trace (int bits);

    /* ---- client instance ---- */

    tormin * tormin_new (void);
    void     tormin_free (tormin * t);

    /* Directory bootstrap: authority key-certs, a signature-verified consensus
     * and the documents it references. timeout_ms bounds the whole operation.
     */
    int tormin_bootstrap (tormin * t, int timeout_ms);

    /* Build a three-hop circuit (guard, middle, exit) able to carry streams to
     * want_port (0: no particular port needed). Retries internally within the
     * timeout. Returns 0 when the circuit is up. */
    int tormin_build_circuit (tormin * t, uint16_t want_port, int timeout_ms);
    /* 1 if a live circuit is established, else 0. */
    int tormin_is_ready (const tormin * t);
    /* Tear the current circuit down (it is also rebuilt on demand). */
    void tormin_destroy_circuit (tormin * t);

    /* ---- streams ---- */

    /* Open a stream to host:port through the exit. host may be a dotted IPv4
     * (sent directly) or a hostname (resolved by the exit). NULL on failure;
     * consult tormin_last_error() for the cause. */
    tormin_stream * tormin_connect (tormin * t, const char * host,
                                    uint16_t port, int timeout_ms);
    /* Write bytes; *written receives the count accepted. 0 ok, -1 failed. */
    int tormin_stream_write (tormin_stream * s, const void * data, int len,
                             int * written, int timeout_ms);
    /* Read up to cap bytes; *n == 0 means the peer closed (END received).
     * Returns 0 while open, -1 on error or timeout. */
    int  tormin_stream_read (tormin_stream * s, void * buf, int cap, int * n,
                             int timeout_ms);
    void tormin_stream_close (tormin_stream * s);

    /* ---- directory lookups through the circuit ---- */

    /* Resolve host to a dotted-quad string via the exit. out_cap >= 16. */
    int tormin_resolve (tormin * t, const char * host, char * out, int out_cap,
                        int timeout_ms);
    /* Reverse lookup (in-addr.arpa) of a dotted-quad; out_cap >= 256. */
    int tormin_resolve_reverse (tormin * t, const char * ipv4, char * out,
                                int out_cap, int timeout_ms);

    /* ---- convenience front-ends ---- */

    /* Blocking HTTP/1.0 GET over a fresh stream. buf receives the response
     * body (headers stripped); *status the HTTP code (0 on transport failure).
     * Returns 0 on a 2xx response, -1 otherwise. */
    int tormin_http_get (tormin * t, const char * url, char * buf, int buf_cap,
                         int * status, int timeout_ms);
    /* Serve SOCKS5 (CONNECT, RESOLVE extensions) on addr:port until interrupted
     * by SIGINT. Blocks. Returns 0 after a clean shutdown, -1 on bind failure.
     */
    int tormin_serve_socks (tormin * t, const char * addr, uint16_t port);

    /* ---- v3 onion services (client side) ---- */

    typedef struct tormin_onion
        tormin_onion; /* one rendezvous with a service */

    /* Connect to a v3 onion service: resolve the descriptor ANONYMOUSLY over
     * dedicated three-hop BEGIN_DIR circuits (single-hop requests are refused
     * by the network; ADR-012 decision 1,
     * docs/torspec/spec/tor-spec/opening-streams.md#opening-a-directory-stream,
     * docs/torspec/spec/rend-spec/deriving-keys.md:434), decrypt both
     * descriptor layers, establish a rendezvous circuit
     * (rend-spec/rendezvous-protocol.md#EST_REND_POINT), introduce via an
     * introduction circuit (rend-spec/introduction-protocol.md#SEND_INTRO1) and
     * finish the hs-ntor handshake
     * (rend-spec/rendezvous-protocol.md#JOIN_REND). timeout_ms bounds the whole
     * pipeline. NULL on failure; consult tormin_last_error(), which names the
     * failing stage: fetch, decrypt, rendezvous, intro, handshake or stream. */
    tormin_onion * tormin_onion_open (tormin *     t,
                                      const char * onion_addr_with_dotonion,
                                      int          timeout_ms);
    /* Close all circuits of this rendezvous and release the handle. 0 always.
     */
    int tormin_onion_close (tormin_onion * o);
    /* Open a stream to the service on port: BEGIN ":<port>" with an empty
     * target address on the joined rendezvous circuit
     * (docs/torspec/spec/rend-spec/managing-streams.md#send-begin). The
     * returned handle works with tormin_stream_read/write/close. NULL on
     * failure. */
    tormin_stream * tormin_onion_connect (tormin_onion * o, uint16_t port,
                                          int timeout_ms);
    /* Canonical service id: 56 base32 characters + ".onion"
     * (docs/torspec/spec/rend-spec/encoding-onion-addresses.md). Never NULL on
     * a live handle. */
    const char * tormin_onion_service_id (const tormin_onion * o);

    /* ---- errors ---- */

    /* NULL, or a short human-readable message about the last failure in this
     * thread of client use. Valid until the next call on the same tormin. */
    const char * tormin_last_error (const tormin * t);

    /* =========================================================================
     * Section 2 — BACKEND INTERFACES
     *
     * tormin touches the network, the clock, the filesystem, cryptography and
     * TLS ONLY through the function tables below. The product libraries ship NO
     * implementation: IMPLEMENTATION IS REQUIRED by the embedder (ADR-013,
     * CODING_STYLE rule 10). Reference implementations, one file per interface,
     * live in sources/tormin-cli/backends/ and are aggregated in
     * tormin_interfaces_reference (link them, or provide your own tables).
     *
     * Every table pointer and every function pointer below MUST be non-NULL
     * unless documented optional. All callbacks run on the single thread that
     * drives the library. OUT buffers marked "malloc" are allocated with
     * malloc() and released by the caller with free(). C99 types only.
     * =========================================================================
     */

    typedef uintptr_t tormin_handle; /* opaque transport handle; 0 = invalid */

    /* Network transport: nonblocking TCP, IPv4 dotted literals. */
    typedef struct tormin_transport
    {
        /* Startup (socket library init). Idempotent; 0 on success, -1 fails. */
        int (*init)(void);
        /* Start a nonblocking connect. 1 connected already, 0 in progress,
         * -1 error. */
        int (*dial)(tormin_handle * out, const char * ip, uint16_t port);
        /* Poll a connect started with 0: 0 still connecting, 1 ok, -1 failed.
         */
        int (*dial_poll)(tormin_handle h);
        /* Bind+listen on ip:port (port 0 = ephemeral; ip NULL = loopback).
         * Returns the listener handle, 0 on error; *bound reports the port. */
        tormin_handle (*listen)(const char * ip, uint16_t port,
                                uint16_t * bound);
        /* Nonblocking accept: 1 accepted (handle + peer filled), 0 nothing
         * pending, -1 error. peer_ip_be uses the same convention as
         * dotted-quad parsing: the first octet is the low byte. */
        int (*accept)(tormin_handle listener, tormin_handle * out,
                      uint32_t * peer_ip_be, uint16_t * peer_port);
        /* Wait readable: 1 yes, 0 timeout, -1 error. timeout_ms < 0 = poll. */
        int (*readable)(tormin_handle h, int timeout_ms);
        /* Write: bytes accepted (> 0), 0 would block, -1 error. */
        int (*send)(tormin_handle h, const void * buf, int len);
        /* Read: bytes delivered (> 0), 0 would-block, -1 error, -2 peer closed
         * (orderly EOF). */
        int (*recv)(tormin_handle h, void * buf, int cap);
        /* Close and release the handle. */
        void (*close)(tormin_handle h);
        /* OPTIONAL escape hatch: the underlying OS socket as an int, for TLS
         * backends that attach file descriptors. */
        int (*native)(tormin_handle h);
    } tormin_transport;

    /* Time. */
    typedef struct tormin_clock
    {
        int64_t (*now_ms)(void);  /* monotonic clock, milliseconds */
        int64_t (*wall_ms)(void); /* wall clock, ms since Unix epoch */
        void (*sleep_ms)(int ms);
    } tormin_clock;

    /* Key/value document storage (directory caches; survive restarts). */
    typedef struct tormin_store
    {
        /* Persist `data` under `name` (0 ok, -1 error). */
        int (*put)(const char * name, const void * data, size_t len);
        /* Load `name`: 0 ok (malloc OUT), -1 absent or error. */
        int (*get)(const char * name, void ** data, size_t * len);
        /* OPTIONAL relocate storage root (NULL = backend default). */
        void (*set_dir)(const char * dir);
    } tormin_store;

    /* Cryptographic primitives, byte-level (tor-spec/preliminaries.md). */
    typedef struct tormin_crypto
    {
        /* CSPRNG: the contract is fail-stop — a backend that cannot deliver
         * entropy MUST abort, never return weak material
         * (tor-spec/preliminaries.md#random-values). */
        void (*rand)(void * p, size_t n); /* CSPRNG */
        int (*sha1)(const void * m, size_t n, uint8_t out[20]);
        int (*sha256)(const void * m, size_t n, uint8_t out[32]);
        int (*sha3_256)(const void * m, size_t n, uint8_t out[32]);
        int (*shake256)(const void * m, size_t n, uint8_t * out, size_t outlen);
        int (*hmac_sha256)(const uint8_t * key, size_t klen, const void * m,
                           size_t n, uint8_t out[32]);
        /* HKDF-SHA256 Expand only
         * (tor-spec/setting-circuit-keys.md#kdf-rfc5869) */
        int (*hkdf_sha256_expand)(const uint8_t * prk, size_t plen,
                                  const uint8_t * info, size_t ilen,
                                  uint8_t * out, size_t outlen);
        /* Incremental digests. algo: 0 = SHA-1, 1 = SHA3-256. */
        void * (*md_new)(int algo);
        int (*md_update)(void * h, const void * m, size_t n);
        int (*md_final)(void * h, uint8_t * out,
                        size_t cap); /* no further update;
                                       md_now/md_clone for
                                       repeat reads */
        int (*md_now)(void * h, uint8_t * out, size_t cap); /* keeps h live */
        void * (*md_clone)(const void * h);
        void (*md_free)(void * h);
        /* AES-CTR keystreams. keylen 16 or 32; zero initial counter. */
        void * (*aes_new)(const uint8_t * key, int keylen);
        int (*aes_crypt)(void * a, const uint8_t * in, size_t n, uint8_t * out);
        void (*aes_free)(void * a);
        int (*aes256_ctr_iv)(const uint8_t key[32], const uint8_t iv[16],
                             uint8_t * out, const uint8_t * in, size_t n);
        /* X25519 (tor-spec/preliminaries.md#x25519) */
        int (*x25519_keygen)(uint8_t priv[32], uint8_t pub[32]);
        int (*x25519)(uint8_t out[32], const uint8_t priv[32],
                      const uint8_t pub[32]);
        /* Ed25519 over a 32-byte seed + public key (rend-spec/deriving-keys.md)
         */
        int (*ed25519_keygen)(uint8_t seed[32], uint8_t pub[32]);
        int (*ed25519_sign)(const uint8_t seed[32], const uint8_t pub[32],
                            const void * m, size_t n, uint8_t sig[64]);
        int (*ed25519_verify)(const uint8_t pub[32], const void * m, size_t n,
                              const uint8_t sig[64]);
        /* RSA PKCS#1 v1.5 verify over a DER RSAPublicKey; hash: 0 = SHA-1,
         * 1 = SHA-256 (tor-spec/preliminaries.md#rsa-digest). */
        int (*rsa_verify)(int hash_alg, const uint8_t * der, size_t dlen,
                          const void * m, size_t n, const uint8_t * sig,
                          size_t slen);
        /* Ed25519 group arithmetic for onion services: 0 torsion-free
         * (rend-spec/deriving-keys.md#check-torsion-free); blinded [h](s*B)
         * point encode (keyblinding-scheme.md#blindedkeys). */
        int (*ed25519_no_torsion)(const uint8_t pub[32]);
        int (*ed25519_blind)(const uint8_t pub[32], const uint8_t * s,
                             size_t slen, uint8_t out[32]);
    } tormin_crypto;

    /* TLS sessions (tor-spec/negotiating-channels.md), transport-handle based.
     */
    typedef struct tormin_tls
    {
        /* Reusable client context (alpn/ciphers per spec). */
        void * (*ctx_client)(void);
        /* Server context with a fresh self-signed cert; DER malloc OUT. */
        void * (*ctx_server_selfsigned)(uint8_t ** der, size_t * len);
        void (*ctx_free)(void * c);
        /* Wrap a transport handle as client (sni may be NULL) or server. */
        void * (*session)(void * ctx, tormin_handle sock, int is_server,
                          const char * sni);
        int (*handshake)(void * t); /* advance; call while state()==1 */
        int (*state)(void * t);     /* 1 pending, 0 complete, -1 error */
        const char * (*version)(void * t);
        int (*write)(void * t, const void * p,
                     size_t n);                     /* bytes, 0 again, -1 */
        int (*read)(void * t, void * buf, int cap); /* bytes, 0 none, -1 */
        const uint8_t * (*peer_der)(void * t, size_t * len);
        /* TLS key material exporter (tor-spec/negotiating-channels.md#tls
         * KEY CERTAIN; works for TLS1.2 PRF and TLS1.3 exporter alike). */
        int (*exporter)(void * t, const char * label, const uint8_t * ctx,
                        size_t clen, size_t want, uint8_t * out);
        void (*free)(void * t);
    } tormin_tls;

    typedef struct tormin_interfaces
    {
        const tormin_transport * transport;
        const tormin_clock *     clock;
        const tormin_store *     store;
        const tormin_crypto *    crypto;
        const tormin_tls *       tls;
    } tormin_interfaces;

    /* Register the backend tables before any other call; all five are
     * REQUIRED. Re-registering the same complete bundle is idempotent. */
    int tormin_set_interfaces (const tormin_interfaces * backends);

    /* Reference bundle (winsock, files, win clock, OpenSSL crypto+TLS); present
     * when the reference backend objects are linked. */
    extern const tormin_interfaces tormin_interfaces_reference;
    /* Individual reference tables, for embedders that mix and match. */
    extern const tormin_transport tormin_transport_winsock;
    extern const tormin_clock     tormin_clock_windows;
    extern const tormin_store     tormin_store_fs;
    extern const tormin_crypto    tormin_crypto_openssl;
    extern const tormin_tls       tormin_tls_openssl;

#ifdef __cplusplus
}
#endif
#endif /* TORMIN_H */
