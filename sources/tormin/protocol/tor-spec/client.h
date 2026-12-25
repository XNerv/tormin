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
 * Caller must know: calls that wait or send through the channel run on the
 * caller thread -- build, stream_open, read, write and the lookups pump the
 * channel internally under a caller-supplied timeout_ms. Constructors return
 * NULL on failure, status calls use 0 for success and -1 for failure, and
 * tm_client.up and tm_stream_eof are boolean queries; tm_client.up gates
 * send_relay and stream DATA/END sends, but not channel setup or DESTROY.
 * Unless a parameter explicitly permits NULL, pointer arguments must be valid.
 * @note BEGIN and RESOLVE tm_buf append results are ignored; growth failure is
 * not reported and can produce partial wire payloads.
*/
#ifndef TORMIN_CLIENT_H
#define TORMIN_CLIENT_H
#include "../dir-spec/bootstrap.h"

/**
 * @brief Client instance: owns the guard channel, built circuit and stream
 * list, and tracks selected hops (layout in client_internal.h).
*/
typedef struct tm_client tm_client;

/**
 * @brief One stream on the client circuit: StreamID, state, receive buffer
 * and list link (layout in client_internal.h).
*/
typedef struct tm_stream tm_stream;

/**
 * @brief Create a client instance on a live bootstrap state.
 * @param boot Bootstrap whose consensus the builder will read (in; borrowed,
 *             not owned, non-NULL and must outlive the client).
 * @return An allocated, zero-initialized client with StreamIDs starting at 1,
 * or NULL only when the
 *         client allocation fails. The TLS context may be NULL when no TLS
 *         backend is available or context creation otherwise fails; this does
 *         not make this constructor fail.
*/
tm_client * tm_client_new (tm_bootstrap * boot);

/**
 * @brief Tear down the circuit and every stream, then release the client.
 * Circuit teardown may send DESTROY; streams are freed without END cells.
 * @param cli Client destroyed (in/out; freed and unusable afterwards; NULL
 *            is ignored).
*/
void tm_client_free (tm_client * cli);

/**
 * @brief Build a guard/middle/exit circuit: select three relays by role, open
 * the guard channel, CREATE2 the guard and EXTEND2 through the middle and the
 * exit. Selected failures retry up to BUILD_MAX_ATTEMPTS attempts; first-hop
 * CREATE2 creation/send failures return immediately.
 * @param cli Client that receives channel, circuit, hop and microdescriptor
 *            tables (in/out; these fields are updated as attempts proceed).
 * @param want_port Exit-policy port to test (in; 0 = build only, no exit
 *                  filter).
 * @param timeout_ms Retry deadline (in; milliseconds; consulted after a
 *                   path-selection failure, not a hard bound on each attempt).
 * @return 0 once the 3-hop circuit is up and the flow windows are armed; -1 on
 * failure or when no attempt succeeds. Not every failure is retried: first-hop
 * CREATE2 creation/send failures return without another attempt. The deadline
 * is consulted only after a path-selection failure, so an attempt started before
 * it can run past it and the attempt count, not the deadline alone, bounds the
 * retries.
 * @note The result of tm_circuit_new_client() is currently unchecked; its
 * allocation failure is not converted into the documented -1 return. This is
 * an implementation issue.
 * @note Handshake and link-specifier tm_buf append results are also ignored;
 * growth failure is not reported and can produce partial handshake payloads.
 * @note The caller must provide no existing circuit or channel; build overwrites
 * those slots rather than releasing prior state.
*/
int tm_client_build (tm_client * cli, uint16_t want_port, int timeout_ms);

/**
 * @brief Report circuit liveness, pumping the channel once only while the
 * circuit is already marked up.
 * @param cli Client queried and possibly pumped (in/out; pending cells are
 *            consumed when the pump runs).
 * @return 1 when cli was up and the pump succeeds; 0 otherwise.
*/
int tm_client_up (tm_client * cli);

/**
 * @brief Drop the current circuit, if any: send DESTROY with reason NONE, free
 * circuit and channel, and clear the liveness flag.
 * @param cli Client whose circuit state is reset (in/out; circ, chan, circid
 *            and up cleared; safe with no circuit; cli itself must be non-NULL).
 * @note Linked streams are not freed or unlinked. tm_chan_free() does not close
 * the underlying socket, and this wrapper does not close it either.
*/
void tm_client_destroy_circuit (tm_client * cli);

/**
 * @brief Open a stream on the circuit: link a fresh stream, send BEGIN
 * ADDR:PORT, and wait for CONNECTED. If the exit policy rejects the port for
 * its public probe address, skip the BEGIN/CONNECTED exchange; cleanup can
 * still send END.
 * @param cli Circuit used; the stream is linked in and unlinked again on
 *            failure (in/out).
 * @param host Destination (in; non-NULL, NUL-terminated dotted IPv4 or a
 *             hostname the exit will resolve).
 * @param port Destination port (in; host order).
 * @param timeout_ms Wait budget checked between pumps; an individual pump can
 *                   overrun it, and CONNECTED received by that pump can succeed.
 * @return The CONNECTED stream, or NULL on allocation/formatting failure, a
 * down circuit, an exit-policy rejection, a send or pump failure, or END/timeout
 * before CONNECTED; a linked failed stream is closed and freed.
*/
tm_stream * tm_stream_open (tm_client * cli, const char * host, uint16_t port,
                            int timeout_ms);

/**
 * @brief Copy buffered DATA out of the stream, pumping the circuit until bytes
 * arrive, the remote closes, or the budget dies.
 * @param stream Stream drained (in/out; rx consumed, state polled).
 * @param dst Destination buffer (out; up to cap bytes copied; must be valid
 *            when cap is nonzero).
 * @param cap Space at dst (in; bytes).
 * @param n Bytes stored (out; set to 0 initially and left 0 on -1. A 0 return
 *          with *n == 0 can mean EOF after rx is drained, but also a zero-cap
 *          read while data remains buffered).
 * @param timeout_ms Wait budget (in; milliseconds; checked after each pump,
 *                   so an individual pump can overrun it).
 * @return 0 when bytes are copied or END/close is observed with rx drained;
 * also 0 with *n == 0 for a zero-cap read with buffered data; -1 when the pump
 * fails or the timeout expires with nothing buffered.
*/
int tm_stream_read (tm_stream * stream, void * dst, size_t cap, size_t * n,
                    int timeout_ms);

/**
 * @brief Push len bytes out as chunked RELAY DATA cells, stalling on a zero
 * package window until a SENDME re-credits it.
 * @param stream Stream written on (in/out; its circuit is pumped while
 *               stalled).
 * @param dst Source bytes (in; len bytes read from here, split into
 *            TOR_STREAM_DATA_CHUNK-sized cells; may be NULL when len is zero).
 * @param len Payload size (in; bytes).
 * @param n Bytes accepted (out; set to 0 initially and updated after each
 *          chunk; it can be partial on either return).
 * @param timeout_ms Deadline (in; milliseconds; checked between chunks and
 *                   while stalled, not a hard bound on an individual send).
 * @return 0 when all chunks are sent or when the deadline expires between
 * chunks (then *n can be less than len); a zero-length write returns 0 without
 * I/O. Returns -1 on a closed stream, circuit down, pump failure, stall past
 * the deadline, or send failure.
*/
int tm_stream_write (tm_stream * stream, const void * dst, size_t len,
                     size_t * n, int timeout_ms);

/**
 * @brief Check whether the remote closed the stream and every buffered byte
 * has been read.
 * @param stream Stream queried (in; not pumped -- bytes still buffered report
 *               0).
 * @return 1 when an END/EOF has arrived and rx is drained; 0 otherwise.
*/
int tm_stream_eof (tm_stream * stream);

/**
 * @brief Close a stream: send END with REASON_MISC when the circuit is still
 * up and the stream is open, unlink it from the client list, and free it.
 * @param stream Stream destroyed (in/out; freed and unlinked; NULL is
 *               ignored).
 * @note If an END send is attempted, its result is ignored; the stream is
 * unlinked and freed regardless of that result.
*/
void tm_stream_close (tm_stream * stream);

/**
 * @brief Ask the exit to resolve a hostname over the circuit (RELAY_RESOLVE, A
 * record).
 * @param cli Client driving the lookup (in/out; capture flags are initialized
 *            after a successful send and may be unchanged on earlier failure;
 *            answer buffers are written only for a parsed answer).
 * @param hostname Name to look up (in; NUL-terminated string; the wire NUL is
 *                 appended here).
 * @param ip4 IPv4 answer (out; 4 octets, written only when 0 is returned; must
 *            be non-NULL).
 * @param timeout_ms Blocking budget (in; milliseconds).
 * @return 0 when an IPv4 A answer arrives in time; -1 on failure, timeout,
 * or a non-A answer.
*/
int tm_client_resolve (tm_client * cli, const char * hostname, uint8_t ip4[4],
                       int timeout_ms);

/**
 * @brief Reverse lookup: RELAY_RESOLVE an in-addr.arpa name and copy the
 * hostname answer out.
 * @param cli Client driving the lookup (in/out; capture flags are initialized
 *            after a successful send and may be unchanged on earlier failure;
 *            answer buffers are written only for a parsed answer).
 * @param arpa Reversed query name (in; NUL-terminated in-addr.arpa string).
 * @param out Hostname answer (out; NUL-terminated and written only on success;
 *            needs res_name_len + 1 bytes of room).
 * @param cap Space at out (in; bytes; the name plus its NUL must fit, so a
 *            name of cap bytes or more fails).
 * @param timeout_ms Blocking budget (in; milliseconds).
 * @return 0 when the answer is a hostname that fits; -1 on failure, timeout,
 * non-hostname answer, or a name too long for cap.
*/
int tm_client_resolve_ptr (tm_client * cli, const char * arpa, char * out,
                           size_t cap, int timeout_ms);

#endif
