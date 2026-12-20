/* tormin — TCP socket seam. Implementation lives behind the
 * tormin_transport interface (include/tormin/tormin.h section 2);
 * this header is pure dispatch + portable IPv4 helpers. */
#ifndef TORMIN_NET_H
#define TORMIN_NET_H
#include <stddef.h>
#include <stdint.h>

typedef uintptr_t tm_sock; /* a socket, in transport-handle form */
#define TM_SOCK_BAD ((tm_sock) ~(uintptr_t) 0)

/* transport->init, idempotent. returns: 0 ok, -1 if no transport is bound. */
int tm_net_init (void);

/* one connection: a dial in flight, or the one just accepted */
typedef struct
{
    tm_sock  fd;
    int      connecting;
    uint32_t ip_be;
    uint16_t port;
} tm_conn;
/* start a nonblocking connect to dotted_ip:port.
 * conn: connection (out; zeroed, then filled). dotted_ip: "a.b.c.d" (in).
 * port: the service port (in). returns: 1 connected already, 0 in progress,
 * -1 failed. */
int tm_conn_connect_nb (tm_conn * conn, const char * dotted_ip, uint16_t port);
/* poll a connect that returned 0. conn: connection (in; the socket is
 * closed on failure). returns: 0 still connecting, 1 ok, -1 failed. */
int tm_conn_connect_poll (tm_conn * conn);

/* bind+listen on dotted_ip:port. dotted_ip: the address (in; NULL =
 * loopback). port: the port (in; 0 = ephemeral). bound_port_out: the port
 * actually bound (out; may be NULL). returns: the listener socket,
 * TM_SOCK_BAD on error. */
tm_sock tm_listen (const char * dotted_ip, uint16_t port,
                   uint16_t * bound_port_out);
/* nonblocking accept on a listener. listener: the listening socket (in).
 * conn: the peer connection (out; only written when one is accepted).
 * returns: 1 accepted, 0 nothing pending, -1 error. */
int tm_accept_nb (tm_sock listener, tm_conn * conn);

/* close a socket. sock: the socket (in; TM_SOCK_BAD is ignored). */
void tm_sock_close (tm_sock sock);
/* wait for readability. sock: the socket (in). timeout_ms: whole-wait
 * budget (in; < 0 polls). returns: 1 readable, 0 timed out, -1 error. */
int tm_sock_pending_data (tm_sock sock, int timeout_ms);

/* nonblocking byte I/O through the transport. sock: the socket (in).
 * buf: bytes to write (in) / the destination (out). len/cap: bytes of buf
 * (in). returns: > 0 bytes moved, 0 would-block, -1 error. */
int tm_send_nb (tm_sock sock, const void * buf, int len);
int tm_recv_nb (tm_sock sock, void * buf, int cap);

/* IPv4 utilities (pure, portable) */
/* dotted decimal -> the value tm_ip4_format renders back.
 * dotted: "a.b.c.d" (in). out_be: the address (out; first octet in the low
 * byte). returns: 0 ok, -1 malformed. */
int tm_ip4_parse (const char * dotted, uint32_t * out_be);
/* the address as "a.b.c.d". ip_be: the value from tm_ip4_parse (in).
 * out/cap: destination (in/out). returns: characters written (a negative
 * snprintf result passes through untouched). */
int tm_ip4_format (uint32_t ip_be, char * out, size_t cap);
/* link-specifier block walk (tor-spec/create-created-cells.md#EXTEND):
 * first value of `type` with exactly `want` bytes, or NULL.
 * block/len: the specifier block (in). type: what to look for (in).
 * want: its exact length (in). returns: a pointer into block, NULL when
 * absent or the block is malformed (fail closed). */
const uint8_t * tm_ls_find (const uint8_t * block, size_t len, uint8_t type,
                            size_t want);
#endif
