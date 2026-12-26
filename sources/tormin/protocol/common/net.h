/**
 * @file
 * @brief TCP socket seam: transport dispatch plus IPv4 helpers.
 * Every socket operation goes through tm_if->transport (ADR-013); no OS type
 * or header appears here. tm_sock mirrors tormin_handle as a uintptr_t and
 * TM_SOCK_BAD marks the no-socket value. Callers must know: with no backend
 * bound the dispatching functions return their documented failure value (or do
 * nothing for tm_sock_close()); a connect is two-step - tm_conn_connect_nb,
 * then tm_conn_connect_poll while it reports 0.
 * @par Spec
 * - docs/torspec/spec/tor-spec/create-created-cells.md#EXTEND: EXTEND2
 *   link-specifier framing for tm_ls_find().
 */
#ifndef TORMIN_NET_H
#define TORMIN_NET_H
#include <stddef.h>
#include <stdint.h>

/**
 * @brief A socket in transport-handle form: the tormin_handle value carried
 * across the seam as a uintptr_t.
 */
typedef uintptr_t tm_sock;

/**
 * @brief The no-socket sentinel: the all-ones tm_sock that tm_listen
 * returns on failure and tm_sock_close ignores.
 */
#define TM_SOCK_BAD ((tm_sock) ~(uintptr_t) 0)

/**
 * @brief Dispatch the transport startup; the transport init is idempotent, so
 * calling again is safe.
 * @return 0 when the transport is up; -1 when no transport table is bound or
 * its init fails.
 */
int tm_net_init (void);

/**
 * @brief One TCP connection: a dial in flight from tm_conn_connect_nb(), or
 * the peer tm_accept_nb() just took.
 */
typedef struct
{
    /**
     * @brief The socket handle in tm_sock form; 0 means that no dial handle was
     * stored.
     */
    tm_sock fd;

    /**
     * @brief Nonzero while the dial is still in flight and
     * tm_conn_connect_poll() must be called; cleared when a poll reports that
     * the dial connected.
     */
    int connecting;

    /**
     * @brief The peer address in transport form; the reference transport uses
     * the first octet in the low byte on the supported platform.
     */
    uint32_t ip_be;

    /**
     * @brief Service or peer port, host byte order (passed to the transport
     * unchanged).
     */
    uint16_t port;
} tm_conn;

/**
 * @brief Resolve dotted_ip, and start a nonblocking dial to dotted_ip:port
 * through the transport; conn is zeroed only once a transport is bound and its
 * init succeeds.
 * @param conn The connection to fill (in/out; must be non-NULL once transport
 *             initialization succeeds; zeroed after the transport and init
 *             checks, fd left 0 when the dial never started; untouched when no
 *             transport is bound or init fails).
 * @param dotted_ip The a.b.c.d address (in; NULL fails like any malformed
 *                  text).
 * @param port The service port, host order (in).
 * @return 1 already connected, 0 in progress (drive tm_conn_connect_poll), -1
 * on any failure: no transport, init failure, malformed address, or transport
 * error.
 * @see tm_conn_connect_poll.
 */
int tm_conn_connect_nb (tm_conn * conn, const char * dotted_ip, uint16_t port);

/**
 * @brief Finish a dial that tm_conn_connect_nb() reported as in progress.
 * @param conn The connection (in/out; must be non-NULL; connecting is cleared
 *             when a poll reports 1; if a poll reports -1, the seam closes the
 *             socket and leaves connecting set; other -1 paths do not close).
 * @return 0 still connecting; 1 when a poll succeeds, or when connecting is
 * already clear and fd is not TM_SOCK_BAD; -1 on failure (including no
 * transport, a poll failure, or a call with connecting clear and fd
 * TM_SOCK_BAD).
 * @see tm_conn_connect_nb.
 */
int tm_conn_connect_poll (tm_conn * conn);

/**
 * @brief Bind and listen on dotted_ip:port through the transport.
 * @param dotted_ip The bind address (in; NULL = loopback).
 * @param port The port, host order (in; 0 = ephemeral).
 * @param bound_port_out The port actually taken (out; may be NULL).
 * @return The listener socket, or TM_SOCK_BAD when no transport is bound, init
 * fails, the address is malformed, or the transport refuses the bind.
 */
tm_sock tm_listen (const char * dotted_ip, uint16_t port,
                   uint16_t * bound_port_out);

/**
 * @brief Take one pending peer from the listener without blocking.
 * @param listener The listening socket (in).
 * @param conn The peer connection (out; must be non-NULL when a peer is
 *             accepted; written only on a 1 result).
 * @return 1 accepted (fd, ip_be and port filled), 0 nothing pending, -1
 * error.
 */
int tm_accept_nb (tm_sock listener, tm_conn * conn);

/**
 * @brief Close a socket through the transport.
 * @param sock The socket (in; TM_SOCK_BAD is ignored, as is any close while no
 *             transport is bound; other values are forwarded to the transport).
 */
void tm_sock_close (tm_sock sock);

/**
 * @brief Wait until the socket has data to read.
 * @param sock The socket (in).
 * @param timeout_ms Whole-wait budget in milliseconds (in; 0 polls without
 *                   waiting, and < 0 waits indefinitely).
 * @return 1 readable, 0 timed out, -1 error (including no transport bound).
 */
int tm_sock_pending_data (tm_sock sock, int timeout_ms);

/**
 * @brief Offer bytes to the socket through the transport without blocking.
 * @param sock The socket (in).
 * @param buf Bytes to write (in; len bytes).
 * @param len Count of bytes of buf (in; forwarded unchanged; negative values
 *            are not checked by this wrapper).
 * @return Bytes accepted (> 0), 0 would-block (retry later), -1 error
 * (including no transport bound).
 */
int tm_send_nb (tm_sock sock, const void * buf, int len);

/**
 * @brief Pull bytes from the socket without blocking; the transport result
 * passes through unchanged.
 * @param sock The socket (in).
 * @param buf The destination (out).
 * @param cap Its size in bytes (in; forwarded unchanged; negative values are
 *            not checked by this wrapper).
 * @return Bytes delivered (> 0), 0 would-block, -1 error or no transport
 * bound, -2 peer closed (orderly EOF).
 */
int tm_recv_nb (tm_sock sock, void * buf, int cap);

/* IPv4 utilities */

/**
 * @brief Parse four scanf-style unsigned fields into the numeric address
 * representation used by the transport.
 * @param dotted The a.b.c.d text (in; NULL fails like any malformed text).
 * The format is "%u.%u.%u.%u%c": leading whitespace and scanf-style signs are
 * accepted when the resulting octets are at most 255, but trailing characters
 * are rejected.
 * @param out_be The address value (out; required; untouched on failure; first
 *               octet in the low byte).
 * @return 0 ok; -1 for NULL or malformed text, wrong field count, a non-numeric
 * field, trailing characters, or an octet over 255.
 */
int tm_ip4_parse (const char * dotted, uint32_t * out_be);

/**
 * @brief Render the address value as a.b.c.d using its uint32_t object
 * representation.
 * @param ip_be The address value (in; on little-endian systems this is the
 *              value from tm_ip4_parse(), with the first octet in the low
 *              byte). A parse/format round trip reverses the octets on a
 *              big-endian system.
 * @param out The destination (out; must be non-NULL when cap > 0; may be NULL
 *            for a zero-capacity length query. For this format, snprintf writes
 *            a NUL terminator whenever cap > 0, including on truncation).
 * @param cap Size of out in bytes (in; 0 requests only the required length).
 * @return The snprintf result: the length that would have been written had
 * cap sufficed, so a value >= cap means the output was truncated; a negative
 * snprintf result passes through untouched.
 */
int tm_ip4_format (uint32_t ip_be, char * out, size_t cap);

/**
 * @brief Walk an EXTEND2 link-specifier block and return the value of its
 * first specifier of type with exactly want bytes.
 * @param block The specifier block (in; block[0] is NSPEC, then type, length
 *              and value triples; may be NULL when len == 0).
 * @param len Bytes of block (in).
 * @param type The specifier type to match (in).
 * @param want The exact value length required (in).
 * @return A borrowed pointer into block, valid while block remains alive, or
 * NULL when len == 0, the specifier is absent, the count is exhausted, or an
 * entry runs past the block (fail closed). Bytes after the NSPEC entries are
 * not validated.
 */
const uint8_t * tm_ls_find (const uint8_t * block, size_t len, uint8_t type,
                            size_t want);
#endif
