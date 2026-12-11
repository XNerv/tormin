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
     * before any other function. Returns 0 on success.
     * returns: 0 ok, -1 if no transport is registered or its init failed. */
    int tormin_init (void);
    /* Release process-wide resources acquired by tormin_init(). */
    void tormin_cleanup (void);
    /* Version string of this library, e.g. "tormin 0.2". Never NULL.
     * returns: a static string, valid for the life of the process. */
    const char * tormin_version (void);

/* Diagnostics. Levels: 0 silent, 1 notices (default), 2 +warnings,
 * 3 +debug protocol trace. Trace selects bitmask streams: CELLS, WIRE. */
#define TORMIN_LOG_SILENT 0
#define TORMIN_LOG_NOTICE 1
#define TORMIN_LOG_VERBOSE 2
#define TORMIN_LOG_DEBUG 3
    /* Set the verbosity floor. level: a TORMIN_LOG_* value (in). */
    void tormin_set_log_level (int level);
#define TORMIN_TRACE_CELLS 1
#define TORMIN_TRACE_WIRE 2
    /* Turn trace streams on. bits: TORMIN_TRACE_* mask (in); ORed into the
     * current selection, never cleared from here. */
    void tormin_set_trace (int bits);

    /* ---- client instance ---- */

    /* New client instance: allocates, touches nothing on the network.
     * returns: the handle, NULL if it could not be allocated. */
    tormin * tormin_new (void);
    /* Close the circuit and release everything the instance owns.
     * t: client handle (in; NULL is ignored). */
    void tormin_free (tormin * t);

    /* Directory bootstrap: authority key-certs, a signature-verified consensus
     * and the documents it references. timeout_ms bounds the whole operation.
     * t: client handle (in/out). timeout_ms: whole-call budget (in).
     * returns: 0 ok (also 0 when already booted), -1 + tormin_last_error(). */
    int tormin_bootstrap (tormin * t, int timeout_ms);

    /* Build a three-hop circuit (guard, middle, exit) able to carry streams to
     * want_port (0: no particular port needed). Retries internally within the
     * timeout. Returns 0 when the circuit is up.
     * t: client handle (in/out; bootstraps on demand). want_port: the port a
     * stream will need (in). timeout_ms: whole-call budget (in).
     * returns: 0 ok, -1 + tormin_last_error(). */
    int tormin_build_circuit (tormin * t, uint16_t want_port, int timeout_ms);
    /* 1 if a live circuit is established, else 0.
     * t: client handle (in; NULL reads as not ready). */
    int tormin_is_ready (const tormin * t);
    /* Tear the current circuit down (it is also rebuilt on demand).
     * t: client handle (in; NULL is ignored). */
    void tormin_destroy_circuit (tormin * t);

    /* ---- streams ---- */

    /* Open a stream to host:port through the exit. host may be a dotted IPv4
     * (sent directly) or a hostname (resolved by the exit). NULL on failure;
     * consult tormin_last_error() for the cause.
     * t: client handle (in/out; builds a circuit on demand). host: the
     * target (in). port: destination port (in). timeout_ms: whole-call
     * budget (in). returns: the stream, NULL + tormin_last_error(). */
    tormin_stream * tormin_connect (tormin * t, const char * host,
                                    uint16_t port, int timeout_ms);
    /* Write bytes; *written receives the count accepted. 0 ok, -1 failed.
     * s: stream (in/out). data: bytes to send (in). len: count (in; a
     * negative len fails). written: bytes accepted (out; may be NULL).
     * timeout_ms: whole-call budget (in). returns: 0 ok, -1 + error. */
    int tormin_stream_write (tormin_stream * s, const void * data, int len,
                             int * written, int timeout_ms);
    /* Read up to cap bytes; *n == 0 means the peer closed (END received).
     * Returns 0 while open, -1 on error or timeout.
     * s: stream (in/out). buf: destination (out). cap: its size (in).
     * n: bytes delivered (out; may be NULL). timeout_ms: wait budget (in). */
    int tormin_stream_read (tormin_stream * s, void * buf, int cap, int * n,
                            int timeout_ms);
    /* Send END if the stream is still open and release the handle.
     * s: stream (in; NULL is ignored). */
    void tormin_stream_close (tormin_stream * s);

    /* ---- directory lookups through the circuit ---- */

    /* Resolve host to a dotted-quad string via the exit. out_cap >= 16.
     * t: client handle (in/out; builds a circuit on demand). host: the name
     * (in). out/out_cap: the quad (out). timeout_ms: whole-call budget (in).
     * returns: 0 ok, -1 + tormin_last_error(). */
    int tormin_resolve (tormin * t, const char * host, char * out, int out_cap,
                        int timeout_ms);
    /* Reverse lookup (in-addr.arpa) of a dotted-quad; out_cap >= 256.
     * t: client handle (in/out; builds a circuit on demand). ipv4: the
     * address to map (in). out/out_cap: the name (out). timeout_ms: whole-call
     * budget (in). returns: 0 ok, -1 + tormin_last_error(). */
    int tormin_resolve_reverse (tormin * t, const char * ipv4, char * out,
                                int out_cap, int timeout_ms);

    /* ---- convenience front-ends ---- */

    /* Blocking HTTP/1.0 GET over a fresh stream. buf receives the response
     * body (headers stripped); *status the HTTP code (0 on transport failure).
     * Returns 0 on a 2xx response, -1 otherwise.
     * t: client handle (in/out). url: an http:// URL (in). buf/buf_cap: the
     * body (out, NUL-terminated). status: the code (out; may be NULL).
     * timeout_ms: whole-call budget (in). returns: 0 on 2xx, else -1 (also
     * -1 + tormin_last_error() on a malformed URL or a failed transport). */
    int tormin_http_get (tormin * t, const char * url, char * buf, int buf_cap,
                         int * status, int timeout_ms);
    /* Serve SOCKS5 (CONNECT, RESOLVE extensions) on addr:port until interrupted
     * by SIGINT. Blocks. Returns 0 after a clean shutdown, -1 on bind failure.
     * t: client handle (in/out; it owns the circuits this serves). addr: the
     * bind address (in). port: the listen port (in; 0 = ephemeral). */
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
     * failing stage: fetch, decrypt, rendezvous, intro, handshake or stream.
     * t: client handle (in/out; bootstraps on demand).
     * onion_addr_with_dotonion: "xxxxxxxx.onion" (in). timeout_ms: budget for
     * the whole pipeline (in). returns: the rendezvous, NULL +
     * tormin_last_error(). */
    tormin_onion * tormin_onion_open (tormin *     t,
                                      const char * onion_addr_with_dotonion,
                                      int          timeout_ms);
    /* Close all circuits of this rendezvous and release the handle. 0 always.
     * o: the rendezvous (in; NULL is accepted). returns: 0. */
    int tormin_onion_close (tormin_onion * o);
    /* Open a stream to the service on port: BEGIN ":<port>" with an empty
     * target address on the joined rendezvous circuit
     * (docs/torspec/spec/rend-spec/managing-streams.md#send-begin). The
     * returned handle works with tormin_stream_read/write/close. NULL on
     * failure.
     * o: the rendezvous (in/out). port: the service port (in). timeout_ms:
     * whole-call budget (in; <= 0 falls back to a built-in 60 s).
     * returns: the stream, NULL + tormin_last_error(). */
    tormin_stream * tormin_onion_connect (tormin_onion * o, uint16_t port,
                                          int timeout_ms);
    /* Canonical service id: 56 base32 characters + ".onion"
     * (docs/torspec/spec/rend-spec/encoding-onion-addresses.md). Never NULL on
     * a live handle.
     * o: the rendezvous (in). returns: static-per-handle text, valid until
     * tormin_onion_close(); NULL when o is NULL. */
    const char * tormin_onion_service_id (const tormin_onion * o);

    /* ---- errors ---- */

    /* NULL, or a short human-readable message about the last failure in this
     * thread of client use. Valid until the next call on the same tormin.
     * t: client handle (in; NULL gives NULL). */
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
         * -1 error. out: the new handle (out). ip: dotted-quad (in).
         * port: the peer port (in). */
        int (*dial)(tormin_handle * out, const char * ip, uint16_t port);
        /* Poll a connect started with 0: 0 still connecting, 1 ok, -1 failed.
         * h: the handle from dial (in). */
        int (*dial_poll)(tormin_handle h);
        /* Bind+listen on ip:port (port 0 = ephemeral; ip NULL = loopback).
         * Returns the listener handle, 0 on error; *bound reports the port.
         * ip/port: the endpoint (in). bound: the port actually taken (out;
         * may be NULL). */
        tormin_handle (*listen)(const char * ip, uint16_t port,
                                uint16_t * bound);
        /* Nonblocking accept: 1 accepted (handle + peer filled), 0 nothing
         * pending, -1 error. listener: the socket to take from (in).
         * out: the peer handle (out). peer_ip_be/peer_port: the peer
         * endpoint (out). peer_ip_be uses the same convention as
         * dotted-quad parsing: the first octet is the low byte. */
        int (*accept)(tormin_handle listener, tormin_handle * out,
                      uint32_t * peer_ip_be, uint16_t * peer_port);
        /* Wait readable: 1 yes, 0 timeout, -1 error. timeout_ms < 0 = poll.
         * h: the handle (in). timeout_ms: the whole-wait budget (in). */
        int (*readable)(tormin_handle h, int timeout_ms);
        /* Write: bytes accepted (> 0), 0 would block, -1 error.
         * h: the handle (in). buf: bytes to send (in). len: count (in). */
        int (*send)(tormin_handle h, const void * buf, int len);
        /* Read: bytes delivered (> 0), 0 would-block, -1 error, -2 peer closed
         * (orderly EOF). h: the handle (in). buf: destination (out).
         * cap: its size (in). */
        int (*recv)(tormin_handle h, void * buf, int cap);
        /* Close and release the handle. h: the handle (in; not used again
         * afterwards). */
        void (*close)(tormin_handle h);
        /* OPTIONAL escape hatch: the underlying OS socket as an int, for TLS
         * backends that attach file descriptors. h: the handle (in). */
        int (*native)(tormin_handle h);
    } tormin_transport;

    /* Time. now_ms/wall_ms: no arguments; sleep_ms: ms (in; <= 0 returns
     * immediately). */
    typedef struct tormin_clock
    {
        int64_t (*now_ms)(void);  /* monotonic clock, milliseconds */
        int64_t (*wall_ms)(void); /* wall clock, ms since Unix epoch */
        void (*sleep_ms)(int ms);
    } tormin_clock;

    /* Key/value document storage (directory caches; survive restarts). */
    typedef struct tormin_store
    {
        /* Persist `data` under `name` (0 ok, -1 error).
         * name: the document key (in). data/len: the payload (in). */
        int (*put)(const char * name, const void * data, size_t len);
        /* Load `name`: 0 ok (malloc OUT), -1 absent or error.
         * name: the key (in). data: the payload (out; caller frees).
         * len: its size (out). */
        int (*get)(const char * name, void ** data, size_t * len);
        /* OPTIONAL relocate storage root (NULL = backend default).
         * dir: the new root (in; may be NULL). */
        void (*set_dir)(const char * dir);
    } tormin_store;

    /* Cryptographic primitives, byte-level (tor-spec/preliminaries.md).
     * Everywhere below: m/n are the message (in: n bytes at m), out the
     * destination (out), key/pub/priv/sig the key material (roles per
     * member). 0 on success, -1 on failure unless stated otherwise. */
    typedef struct tormin_crypto
    {
        /* CSPRNG: the contract is fail-stop — a backend that cannot deliver
         * entropy MUST abort, never return weak material
         * (tor-spec/preliminaries.md#random-values).
         * p: destination (out). n: byte count (in). No status is returned:
         * a failure is fatal by contract. */
        void (*rand)(void * p, size_t n); /* CSPRNG */
        /* SHA-1: m/n (in) -> out (out: 20 bytes). */
        int (*sha1)(const void * m, size_t n, uint8_t out[20]);
        /* SHA-256: m/n (in) -> out (out: 32 bytes). */
        int (*sha256)(const void * m, size_t n, uint8_t out[32]);
        /* SHA3-256: m/n (in) -> out (out: 32 bytes). */
        int (*sha3_256)(const void * m, size_t n, uint8_t out[32]);
        /* SHAKE256 extendable output: m/n (in) -> out (out: outlen bytes). */
        int (*shake256)(const void * m, size_t n, uint8_t * out, size_t outlen);
        /* HMAC-SHA256: key (in: klen bytes), m/n (in) -> out (out: 32). */
        int (*hmac_sha256)(const uint8_t * key, size_t klen, const void * m,
                           size_t n, uint8_t out[32]);
        /* HKDF-SHA256 Expand only
         * (tor-spec/setting-circuit-keys.md#kdf-rfc5869).
         * prk/plen: the pseudorandom key (in). info/ilen: context (in).
         * out/outlen: the expanded key material (out). */
        int (*hkdf_sha256_expand)(const uint8_t * prk, size_t plen,
                                  const uint8_t * info, size_t ilen,
                                  uint8_t * out, size_t outlen);
        /* Incremental digests. algo: 0 = SHA-1, 1 = SHA3-256 (in).
         * returns: the context handle, NULL if it could not be made. */
        void * (*md_new)(int algo);
        /* Append m/n (in) to the running context h (in/out). */
        int (*md_update)(void * h, const void * m, size_t n);
        int (*md_final)(void * h, uint8_t * out,
                        size_t cap); /* no further update;
                                       md_now/md_clone for
                                       repeat reads */
        int (*md_now)(void * h, uint8_t * out, size_t cap); /* keeps h live */
        /* Copy of a live context h (in). returns: the clone, NULL on
         * failure. */
        void * (*md_clone)(const void * h);
        /* Release the context h (in; may be NULL). */
        void (*md_free)(void * h);
        /* AES-CTR keystreams. keylen 16 or 32; zero initial counter.
         * key (in: keylen bytes). returns: the stream, NULL on failure. */
        void * (*aes_new)(const uint8_t * key, int keylen);
        /* Crypt in (in: n bytes) through the stream a (in/out: keystream
         * advances) into out (out). */
        int (*aes_crypt)(void * a, const uint8_t * in, size_t n, uint8_t * out);
        /* Release the stream a (in; may be NULL). */
        void (*aes_free)(void * a);
        /* One-shot AES-256-CTR with an explicit counter block: key/iv (in),
         * in (in: n bytes) -> out (out). */
        int (*aes256_ctr_iv)(const uint8_t key[32], const uint8_t iv[16],
                             uint8_t * out, const uint8_t * in, size_t n);
        /* X25519 (tor-spec/preliminaries.md#x25519). priv/pub: the pair
         * (out: 32 bytes each). */
        int (*x25519_keygen)(uint8_t priv[32], uint8_t pub[32]);
        /* Shared secret out (out: 32 bytes) = priv (in) * pub (in). */
        int (*x25519)(uint8_t out[32], const uint8_t priv[32],
                      const uint8_t pub[32]);
        /* Ed25519 over a 32-byte seed + public key
         * (rend-spec/deriving-keys.md). Key pair: seed/pub (out: 32 bytes
         * each). */
        int (*ed25519_keygen)(uint8_t seed[32], uint8_t pub[32]);
        /* Signature: seed/pub (in), m/n (in) -> sig (out: 64 bytes). */
        int (*ed25519_sign)(const uint8_t seed[32], const uint8_t pub[32],
                            const void * m, size_t n, uint8_t sig[64]);
        /* Verify: pub (in: 32 bytes), m/n (in), sig (in: 64 bytes).
         * returns: 0 valid, -1 rejected or malformed. */
        int (*ed25519_verify)(const uint8_t pub[32], const void * m, size_t n,
                              const uint8_t sig[64]);
        /* RSA PKCS#1 v1.5 verify over a DER RSAPublicKey; hash: 0 = SHA-1,
         * 1 = SHA-256 (tor-spec/preliminaries.md#rsa-digest).
         * der/dlen: the public key (in). m/n: the message (in). sig/slen: the
         * signature (in). returns: 0 valid, -1 rejected or malformed. */
        int (*rsa_verify)(int hash_alg, const uint8_t * der, size_t dlen,
                          const void * m, size_t n, const uint8_t * sig,
                          size_t slen);
        /* Ed25519 group arithmetic for onion services: 0 torsion-free
         * (rend-spec/deriving-keys.md#check-torsion-free); blinded [h](s*B)
         * point encode (keyblinding-scheme.md#blindedkeys).
         * pub (in: 32 bytes). returns: 0 torsion-free, -1 rejected. */
        int (*ed25519_no_torsion)(const uint8_t pub[32]);
        /* Blinding: pub (in: 32 bytes) with the secret scalar s (in: slen
         * bytes) -> out (out: 32 bytes, the blinded key). */
        int (*ed25519_blind)(const uint8_t pub[32], const uint8_t * s,
                             size_t slen, uint8_t out[32]);
    } tormin_crypto;

    /* TLS sessions (tor-spec/negotiating-channels.md), transport-handle based.
     * t: the session (in/out unless a member says otherwise); 0 on success,
     * -1 on failure unless stated. */
    typedef struct tormin_tls
    {
        /* Reusable client context (alpn/ciphers per spec).
         * returns: the context, NULL on failure. */
        void * (*ctx_client)(void);
        /* Server context with a fresh self-signed cert; DER malloc OUT.
         * der: the certificate (out; caller frees). len: its size (out).
         * returns: the context, NULL on failure. */
        void * (*ctx_server_selfsigned)(uint8_t ** der, size_t * len);
        /* Release a context made above. c: the context (in; may be NULL). */
        void (*ctx_free)(void * c);
        /* Wrap a transport handle as client (sni may be NULL) or server.
         * ctx: a context from above (in). sock: the transport handle (in).
         * is_server: 1 server side, 0 client (in). sni: the peer name to
         * advertise (in; may be NULL). returns: the session, NULL on
         * failure. */
        void * (*session)(void * ctx, tormin_handle sock, int is_server,
                          const char * sni);
        int (*handshake)(void * t); /* advance; call while state()==1 */
        int (*state)(void * t);     /* 1 pending, 0 complete, -1 error */
        /* Negotiated protocol name (e.g. "TLSv1.3").
         * returns: static text, NULL before the handshake completes. */
        const char * (*version)(void * t);
        int (*write)(void * t, const void * p,
                     size_t n);                     /* bytes, 0 again, -1 */
        int (*read)(void * t, void * buf, int cap); /* bytes, 0 none, -1 */
        /* Peer certificate: der/len (out: the DER, owned by the session,
         * valid until the session is freed). returns: the bytes, NULL with
         * no peer. */
        const uint8_t * (*peer_der)(void * t, size_t * len);
        /* TLS key material exporter (tor-spec/negotiating-channels.md#tls
         * KEY CERTAIN; works for TLS1.2 PRF and TLS1.3 exporter alike).
         * label: the exporter label (in). ctx/clen: the context string (in;
         * may be NULL/0). want: bytes wanted (in). out: destination (out). */
        int (*exporter)(void * t, const char * label, const uint8_t * ctx,
                        size_t clen, size_t want, uint8_t * out);
        /* Close the session and release it. t: the session (in; not used
         * afterwards). */
        void (*free)(void * t);
    } tormin_tls;

    /* The five backend tables, in one bundle. Every member is REQUIRED
     * (tormin_set_interfaces rejects a NULL one); the library keeps the
     * pointers, so the tables must outlive every call made through them. */
    typedef struct tormin_interfaces
    {
        const tormin_transport * transport;
        const tormin_clock *     clock;
        const tormin_store *     store;
        const tormin_crypto *    crypto;
        const tormin_tls *       tls;
    } tormin_interfaces;

    /* Register the backend tables before any other call; all five are
     * REQUIRED. Re-registering the same complete bundle is idempotent.
     * backends: the bundle (in; kept by pointer, must outlive the calls).
     * returns: 0 ok, -1 if the bundle or any required table is NULL. */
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
