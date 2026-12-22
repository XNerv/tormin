/**
 * @file
 * @brief High-level client contract: one circuit, streams on it, and exit-side
 * hostname lookups.
 * Declares the internal entry points the public wrapper in
 * sources/tormin/tormin.c calls: instance lifecycle, guard/middle/exit build,
 * stream open/read/write/eof/close, and RESOLVE/PTR lookups over
 * docs/torspec/spec/tor-spec/opening-streams.md, closing-streams.md,
 * remote-hostname-lookup.md and tearing-down-circuits.md. It is a contract, not
 * the public API -- include/tormin/tormin.h is that; the embedder supplies the
 * backends (ADR-013).
 * Caller must know: everything blocks on the caller thread -- build,
 * stream_open, read, write and the lookups pump the channel internally under
 * a caller-supplied timeout_ms; 0 or NULL means failure; and tm_client.up
 * decides whether any send goes out at all. */
#ifndef TORMIN_CLIENT_H
#define TORMIN_CLIENT_H
#include "../dir-spec/bootstrap.h"

/** @brief Client instance: owns the guard channel, the built circuit, the
 * selected hops and the stream list (layout in client_internal.h). */
typedef struct tm_client tm_client;

/** @brief One stream on the client circuit: StreamID, state, receive buffer
 * and list link (layout in client_internal.h). */
typedef struct tm_stream tm_stream;

/** @brief Create a client instance on a live bootstrap state.
 * @param boot Bootstrap whose consensus the builder will read (in; borrowed,
 *             not owned, must outlive the client).
 * @return A zeroed client with StreamIDs starting at 1, or NULL on
 * allocation failure. */
tm_client * tm_client_new (tm_bootstrap * boot);

/** @brief Tear down the circuit and every stream -- no END cells, the circuit
 * is already gone -- then release the client itself.
 * @param cli Client destroyed (in/out; freed and unusable afterwards; NULL
 *            is ignored). */
void tm_client_free (tm_client * cli);

/** @brief Build a guard/middle/exit circuit: select three relays by role, open
 * the guard channel, CREATE2 the guard and EXTEND2 through the middle and the
 * exit, retrying the whole path for up to BUILD_MAX_ATTEMPTS attempts.
 * @param cli Client that receives channel, circuit, hop and microdescriptor
 *            tables (in/out; any previous circuit is dropped per attempt).
 * @param want_port Exit-policy port to guess (in; 0 = build only, no exit
 *                  filter).
 * @param timeout_ms Whole-call blocking budget (in; milliseconds).
 * @return 0 once the 3-hop circuit is up and the flow windows are armed; -1
 * when no attempt succeeds. The deadline is consulted only after a
 * path-selection failure, so an attempt started before it can run past it
 * and the attempt count, not the deadline alone, bounds the retries. */
int tm_client_build (tm_client * cli, uint16_t want_port, int timeout_ms);

/** @brief Report circuit liveness, pumping the channel once first so the answer
 * is current.
 * @param cli Client pumped (in/out; pending cells are consumed).
 * @return 1 while the circuit is up and the pump succeeds; 0 otherwise. */
int tm_client_up (tm_client * cli);

/** @brief Drop the current circuit, if any: send DESTROY with reason NONE, free
 * circuit and channel, and clear the liveness flag.
 * @param cli Circuit state reset (in/out; circ, chan, circid and up cleared;
 *            safe with no circuit). */
void tm_client_destroy_circuit (tm_client * cli);

/** @brief Open a stream on the circuit: link a fresh stream, send BEGIN
 * ADDR:PORT -- skipping the round-trip when the exit policy summary cannot
 * allow the port -- and wait for CONNECTED.
 * @param cli Circuit used; the stream is linked in and unlinked again on
 *            failure (in/out).
 * @param host Destination (in; dotted IPv4 or a hostname the exit will
 *             resolve).
 * @param port Destination port (in; host order).
 * @param timeout_ms Wait for CONNECTED (in; milliseconds).
 * @return The CONNECTED stream, or NULL when the circuit is down, the exit
 * summary rejects the port, the send fails, or END/timeout arrives first; a
 * failed stream is closed and freed. */
tm_stream * tm_stream_open (tm_client * cli, const char * host, uint16_t port,
                            int timeout_ms);

/** @brief Copy buffered DATA out of the stream, pumping the circuit until bytes
 * arrive, the remote closes, or the budget dies.
 * @param stream Stream drained (in/out; rx consumed, state polled).
 * @param dst Destination buffer (out; up to cap bytes copied).
 * @param cap Space at dst (in; bytes).
 * @param n Bytes stored (out; 0 initially and left 0 on -1, so *n == 0 alone
 *          does not mean EOF - only a 0 return with *n == 0 is the remote-EOF
 *          read, END or close seen with rx drained).
 * @param timeout_ms Blocking budget (in; milliseconds).
 * @return 0 on a successful read, including the zero-byte EOF read; -1 when
 * the pump fails or the timeout expires with nothing buffered. */
int tm_stream_read (tm_stream * stream, void * dst, size_t cap, size_t * n,
                    int timeout_ms);

/** @brief Push len bytes out as chunked RELAY DATA cells, stalling on a zero
 * package window until a SENDME re-credits it.
 * @param stream Stream written on (in/out; its circuit is pumped while
 *               stalled).
 * @param dst Source bytes (in; len bytes read from here, split into
 *            TOR_STREAM_DATA_CHUNK-sized cells).
 * @param len Payload size (in; bytes).
 * @param n Bytes accepted (out; equals the offset reached, so a deadline break
 *          leaves 0 < *n < len with 0 returned).
 * @param timeout_ms Whole-call budget (in; milliseconds).
 * @return 0 when every chunk sent cleanly -- possibly with *n < len if the
 * deadline expired between chunks; -1 on a closed stream, circuit down,
 * stall past the deadline, or send failure. */
int tm_stream_write (tm_stream * stream, const void * dst, size_t len,
                     size_t * n, int timeout_ms);

/** @brief Check whether the remote closed the stream and every buffered byte
 * has been read.
 * @param stream Stream queried (in; not pumped -- bytes still buffered report
 *               0).
 * @return 1 when an END/EOF has arrived and rx is drained; 0 otherwise. */
int tm_stream_eof (tm_stream * stream);

/** @brief Close a stream: send END with REASON_MISC when the circuit is still
 * up and the stream is open, unlink it from the client list, and free it.
 * @param stream Stream destroyed (in/out; freed and unlinked; NULL is
 *               ignored). */
void tm_stream_close (tm_stream * stream);

/** @brief Ask the exit to resolve a hostname over the circuit (RELAY_RESOLVE, A
 * record).
 * @param cli Client driving the lookup (in/out; capture slots written).
 * @param hostname Name to look up (in; NUL-terminated string; the wire NUL is
 *                 appended here).
 * @param ip4 IPv4 answer (out; 4 octets, written only when 0 is returned).
 * @param timeout_ms Blocking budget (in; milliseconds).
 * @return 0 when an IPv4 A answer arrives in time; -1 on failure, timeout,
 * or a non-A answer. */
int tm_client_resolve (tm_client * cli, const char * hostname, uint8_t ip4[4],
                       int timeout_ms);

/** @brief Reverse lookup: RELAY_RESOLVE an in-addr.arpa name and copy the
 * hostname answer out.
 * @param cli Client driving the lookup (in/out; capture slots written).
 * @param arpa Reversed query name (in; NUL-terminated in-addr.arpa string).
 * @param out Hostname answer (out; NUL-terminated; needs res_name_len + 1 bytes
 *            of room).
 * @param cap Space at out (in; bytes; a name that needs cap or more fails).
 * @param timeout_ms Blocking budget (in; milliseconds).
 * @return 0 when the answer is a hostname that fits; -1 on failure, timeout,
 * non-hostname answer, or a name too long for cap. */
int tm_client_resolve_ptr (tm_client * cli, const char * arpa, char * out,
                           size_t cap, int timeout_ms);

#endif
