/* tormin - a minimal Tor client library.
 *
 * This is the ONLY public header. Everything else in the tree is internal
 * (src/internal/): wire formats, crypto, directory parsing, path selection.
 * No OpenSSL, no sockets, no protocol structs appear here; C99 types only.
 *
 * Typical use:
 *      tormin_init();
 *      tormin *t = tormin_new();
 *      tormin_bootstrap(t, 120000);
 *      tormin_build_circuit(t, 80, 90000);
 *      tormin_stream *s = tormin_connect(t, "example.com", 80, 30000);
 *      tormin_stream_write(s, req, reqlen, &n, 20000);
 *      while (tormin_stream_read(s, buf, sizeof buf, &n, 25000) == 0 && n) fwrite(buf, 1, n,
 * stdout); tormin_stream_close(s); tormin_free(t); tormin_cleanup();
 */
#ifndef TORMIN_H
#define TORMIN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct tormin tormin;               /* opaque client */
typedef struct tormin_stream tormin_stream; /* one stream on its client's circuit */

/* ---- library lifecycle ---- */

/* Initialize the library (network stack and crypto providers). Call once
 * before any other function. Returns 0 on success. */
int tormin_init(void);
/* Release process-wide resources acquired by tormin_init(). */
void tormin_cleanup(void);
/* Version string of this library, e.g. "tormin 0.2". Never NULL. */
const char *tormin_version(void);

/* Diagnostics. Levels: 0 silent, 1 notices (default), 2 +warnings,
 * 3 +debug protocol trace. Trace selects bitmask streams: CELLS, WIRE. */
#define TORMIN_LOG_SILENT 0
#define TORMIN_LOG_NOTICE 1
#define TORMIN_LOG_VERBOSE 2
#define TORMIN_LOG_DEBUG 3
void tormin_set_log_level(int level);
#define TORMIN_TRACE_CELLS 1
#define TORMIN_TRACE_WIRE 2
void tormin_set_trace(int bits);

/* ---- client instance ---- */

tormin *tormin_new(void);
void tormin_free(tormin *t);

/* Directory bootstrap: authority key-certs, a signature-verified consensus
 * and the documents it references. timeout_ms bounds the whole operation. */
int tormin_bootstrap(tormin *t, int timeout_ms);

/* Build a three-hop circuit (guard, middle, exit) able to carry streams to
 * want_port (0: no particular port needed). Retries internally within the
 * timeout. Returns 0 when the circuit is up. */
int tormin_build_circuit(tormin *t, uint16_t want_port, int timeout_ms);
/* 1 if a live circuit is established, else 0. */
int tormin_is_ready(const tormin *t);
/* Tear the current circuit down (it is also rebuilt on demand). */
void tormin_destroy_circuit(tormin *t);

/* ---- streams ---- */

/* Open a stream to host:port through the exit. host may be a dotted IPv4
 * (sent directly) or a hostname (resolved by the exit). NULL on failure;
 * consult tormin_last_error() for the cause. */
tormin_stream *tormin_connect(tormin *t, const char *host, uint16_t port, int timeout_ms);
/* Write bytes; *written receives the count accepted. 0 ok, -1 failed. */
int tormin_stream_write(tormin_stream *s, const void *data, int len, int *written,
                        int timeout_ms);
/* Read up to cap bytes; *n == 0 means the peer closed (END received).
 * Returns 0 while open, -1 on error or timeout. */
int tormin_stream_read(tormin_stream *s, void *buf, int cap, int *n, int timeout_ms);
void tormin_stream_close(tormin_stream *s);

/* ---- directory lookups through the circuit ---- */

/* Resolve host to a dotted-quad string via the exit. out_cap >= 16. */
int tormin_resolve(tormin *t, const char *host, char *out, int out_cap, int timeout_ms);
/* Reverse lookup (in-addr.arpa) of a dotted-quad; out_cap >= 256. */
int tormin_resolve_reverse(tormin *t, const char *ipv4, char *out, int out_cap, int timeout_ms);

/* ---- convenience front-ends ---- */

/* Blocking HTTP/1.0 GET over a fresh stream. buf receives the response
 * body (headers stripped); *status the HTTP code (0 on transport failure).
 * Returns 0 on a 2xx response, -1 otherwise. */
int tormin_http_get(tormin *t, const char *url, char *buf, int buf_cap, int *status,
                    int timeout_ms);
/* Serve SOCKS5 (CONNECT, RESOLVE extensions) on addr:port until interrupted
 * by SIGINT. Blocks. Returns 0 after a clean shutdown, -1 on bind failure. */
int tormin_serve_socks(tormin *t, const char *addr, uint16_t port);

/* ---- v3 onion services (client side) ---- */

typedef struct tormin_onion tormin_onion; /* one rendezvous with a service */

/* Connect to a v3 onion service: resolve the descriptor ANONYMOUSLY over
 * one-hop BEGIN_DIR circuits (docs/torspec/spec/rend-spec/deriving-keys.md:434),
 * decrypt both descriptor layers, establish a rendezvous circuit
 * (rend-spec/rendezvous-protocol.md#EST_REND_POINT), introduce via an
 * introduction circuit (rend-spec/introduction-protocol.md#SEND_INTRO1) and
 * finish the hs-ntor handshake (rend-spec/rendezvous-protocol.md#JOIN_REND).
 * timeout_ms bounds the whole pipeline. NULL on failure; consult
 * tormin_last_error(), which names the failing stage: fetch, decrypt,
 * rendezvous, intro, handshake or stream. */
tormin_onion *tormin_onion_open(tormin *t, const char *onion_addr_with_dotonion,
                                int timeout_ms);
/* Close all circuits of this rendezvous and release the handle. 0 always. */
int tormin_onion_close(tormin_onion *o);
/* Open a stream to the service on port: BEGIN ":<port>" with an empty target
 * address on the joined rendezvous circuit
 * (docs/torspec/spec/rend-spec/managing-streams.md#send-begin). The returned
 * handle works with tormin_stream_read/write/close. NULL on failure. */
tormin_stream *tormin_onion_connect(tormin_onion *o, uint16_t port, int timeout_ms);
/* Canonical service id: 56 base32 characters + ".onion"
 * (docs/torspec/spec/rend-spec/encoding-onion-addresses.md). Never NULL on a
 * live handle. */
const char *tormin_onion_service_id(const tormin_onion *o);

/* ---- errors ---- */

/* NULL, or a short human-readable message about the last failure in this
 * thread of client use. Valid until the next call on the same tormin. */
const char *tormin_last_error(const tormin *t);

#ifdef __cplusplus
}
#endif
#endif /* TORMIN_H */
