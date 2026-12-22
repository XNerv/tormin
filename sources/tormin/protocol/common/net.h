/**
 * @file
 * @brief TCP socket seam: transport dispatch plus portable IPv4 helpers.
 * Every socket operation goes through tm_if->transport (tormin.h section 2,
 * ADR-013); no OS type or header appears here. tm_sock mirrors tormin_handle
 * as a uintptr_t and TM_SOCK_BAD marks the no-socket value. Callers must
 * know: with no backend bound every entry point takes its failure shape (-1,
 * or TM_SOCK_BAD), and a connect is two-step - tm_conn_connect_nb, then
 * tm_conn_connect_poll while it reports 0. */
#ifndef TORMIN_NET_H
#define TORMIN_NET_H
#include <stddef.h>
#include <stdint.h>

/** @brief A socket in transport-handle form: the tormin_handle value carried
 * across the seam as a uintptr_t. */
typedef uintptr_t tm_sock;

/** @brief The no-socket sentinel: the all-ones tm_sock that tm_listen
 * returns on failure and tm_sock_close ignores. */
#define TM_SOCK_BAD ((tm_sock) ~(uintptr_t) 0)

/** @brief Dispatch the transport startup; the transport init is idempotent, so
 * calling again is safe.
 * @return 0 when the transport is up; -1 when no transport table is bound or
 * its init fails. */
int tm_net_init (void);

/** @brief One TCP connection: a dial in flight from tm_conn_connect_nb(), or
 * the peer tm_accept_nb() just took. */
typedef struct
{
    /** @brief The socket handle in tm_sock form; a failed
     * tm_conn_connect_nb() leaves it 0 (no dial started). */
    tm_sock fd;

    /** @brief Nonzero while the dial is still in flight and
     * tm_conn_connect_poll() must be called; cleared once the dial
     * completes. */
    int connecting;

    /** @brief The peer address with the first octet in the low byte - the
     * same convention as in_addr.s_addr on this platform. */
    uint32_t ip_be;

    /** @brief Service or peer port, host byte order (passed to the transport
     * unchanged). */
    uint16_t port;
} tm_conn;

/** @brief Resolve dotted_ip, and start a nonblocking dial to dotted_ip:port
 * through the transport; conn is zeroed only once a transport is bound and its
 * init succeeds.
 * @param conn The connection to fill (in/out; zeroed after the transport and
 *             init checks, fd left 0 when the dial never started; untouched
 *             when no transport is bound or init fails).
 * @param dotted_ip The a.b.c.d address (in; NULL fails like any malformed
 *                  text).
 * @param port The service port, host order (in).
 * @return 1 already connected, 0 in progress (drive tm_conn_connect_poll), -1
 * on any failure: no transport, malformed address, or transport error.
 * @see tm_conn_connect_poll. */
int tm_conn_connect_nb (tm_conn * conn, const char * dotted_ip, uint16_t port);

/** @brief Finish a dial that tm_conn_connect_nb() reported as in progress.
 * @param conn The connection (in/out; connecting is cleared only on a 1 result;
 *             on a -1 result the seam closes the socket and connecting is left
 *             set).
 * @return 0 still connecting, 1 connected, -1 failed (including a call on a
 * connection whose fd is TM_SOCK_BAD).
 * @see tm_conn_connect_nb. */
int tm_conn_connect_poll (tm_conn * conn);

/** @brief Bind and listen on dotted_ip:port through the transport.
 * @param dotted_ip The bind address (in; NULL = loopback).
 * @param port The port, host order (in; 0 = ephemeral).
 * @param bound_port_out The port actually taken (out; may be NULL).
 * @return The listener socket, or TM_SOCK_BAD when no transport is bound,
 * init fails, or the transport refuses the bind. */
tm_sock tm_listen (const char * dotted_ip, uint16_t port,
                   uint16_t * bound_port_out);

/** @brief Take one pending peer from the listener without blocking.
 * @param listener The listening socket (in).
 * @param conn The peer connection (out; written only when a peer is accepted).
 * @return 1 accepted (fd, ip_be and port filled), 0 nothing pending, -1
 * error. */
int tm_accept_nb (tm_sock listener, tm_conn * conn);

/** @brief Close a socket through the transport.
 * @param sock The socket (in; TM_SOCK_BAD is ignored, as is any close while
 *             no transport is bound). */
void tm_sock_close (tm_sock sock);

/** @brief Wait until the socket has data to read.
 * @param sock The socket (in).
 * @param timeout_ms Whole-wait budget in milliseconds (in; < 0 polls without
 *                   waiting).
 * @return 1 readable, 0 timed out, -1 error (including no transport bound). */
int tm_sock_pending_data (tm_sock sock, int timeout_ms);

/** @brief Queue bytes on the socket without blocking.
 * @param sock The socket (in).
 * @param buf Bytes to write (in).
 * @param len Count of bytes of buf (in).
 * @return Bytes accepted (> 0), 0 would-block (retry later), -1 error
 * (including no transport bound). */
int tm_send_nb (tm_sock sock, const void * buf, int len);

/** @brief Pull bytes from the socket without blocking; the transport result
 * passes through unchanged.
 * @param sock The socket (in).
 * @param buf The destination (out).
 * @param cap Its size in bytes (in).
 * @return Bytes delivered (> 0), 0 would-block, -1 error or no transport
 * bound, -2 peer closed (orderly EOF). */
int tm_recv_nb (tm_sock sock, void * buf, int cap);

/* IPv4 utilities (pure, portable) */

/** @brief Parse a dotted-quad into the value tm_ip4_format renders back.
 * @param dotted The a.b.c.d text (in; NULL fails like any malformed text).
 * @param out_be The address value (out; first octet in the low byte).
 * @return 0 ok; -1 malformed - wrong field count, a non-numeric field, or an
 * octet over 255. */
int tm_ip4_parse (const char * dotted, uint32_t * out_be);

/** @brief Render the address value as a.b.c.d into out.
 * @param ip_be The value from tm_ip4_parse (in; octets read in storage order).
 * @param out The destination (out; NUL-terminated within cap).
 * @param cap Size of out in bytes (in).
 * @return The snprintf result: the length that would have been written had
 * cap sufficed, so a value >= cap means the output was truncated; a negative
 * snprintf result passes through untouched. */
int tm_ip4_format (uint32_t ip_be, char * out, size_t cap);

/** @brief Walk a link-specifier block and return the value of its first
 * specifier of type with exactly want bytes.
 * @param block The specifier block (in; block[0] is NSPEC, then type, length
 *              and value triples).
 * @param len Bytes of block (in).
 * @param type The specifier type to match (in).
 * @param want The exact value length required (in).
 * @return A pointer into block, or NULL when the specifier is absent, the count
 * is exhausted, or an entry runs past the block (fail closed).
 * The EXTEND link-specifier framing:
 * docs/torspec/spec/tor-spec/create-created-cells.md#EXTEND. */
const uint8_t * tm_ls_find (const uint8_t * block, size_t len, uint8_t type,
                            size_t want);
#endif
