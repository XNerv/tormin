/* tormin — TCP socket seam. Implementation lives behind the
 * tormin_transport interface (include/tormin/tormin.h section 2);
 * this header is pure dispatch + portable IPv4 helpers. */
#ifndef TORMIN_NET_H
#define TORMIN_NET_H
#include <stdint.h>

typedef uintptr_t tm_sock;
#define TM_SOCK_BAD ((tm_sock) ~(uintptr_t) 0)

int tm_net_init (void); /* transport->init, idempotent */

typedef struct
{
    tm_sock  fd;
    int      connecting;
    uint32_t ip_be;
    uint16_t port;
} tm_conn;
/* start a nonblocking connect to dotted_ip:port */
int tm_conn_connect_nb (tm_conn * c, const char * dotted_ip, uint16_t port);
/* 0 = still connecting, 1 = ok, -1 = failed */
int tm_conn_connect_poll (tm_conn * c);

/* bind+listen on dotted_ip:port; *bound_port_out gets the bound port */
tm_sock tm_listen (const char * dotted_ip, uint16_t port,
                   uint16_t * bound_port_out);
int     tm_accept_nb (tm_sock   listener,
                      tm_conn * out); /* 1 accepted, 0 nothing, -1 error */

/* close a socket */
void tm_sock_close (tm_sock s);
int  tm_sock_pending_data (tm_sock s, int timeout_ms); /* wait readable */

/* nonblocking byte I/O through the transport: >0 bytes, 0 would-block,
 * -1 error */
int tm_send_nb (tm_sock s, const void * buf, int len);
int tm_recv_nb (tm_sock s, void * buf, int cap);

/* IPv4 utilities (pure, portable) */
int tm_ip4_parse (const char * dotted, uint32_t * out_be);
int tm_ip4_format (uint32_t ip_be, char * out, size_t cap);
/* link-specifier block walk (tor-spec/create-created-cells.md#EXTEND):
 * first value of `type` with exactly `want` bytes, or NULL */
const uint8_t * tm_ls_find (const uint8_t * block, size_t len, uint8_t type,
                            size_t want);
#endif
