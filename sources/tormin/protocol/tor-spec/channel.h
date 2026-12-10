/* tormin — TLS channel + in-protocol handshake
 * (docs/torspec/spec/tor-spec/negotiating-channels.md) */
#ifndef TORMIN_CHANNEL_H
#define TORMIN_CHANNEL_H
#include "tls.h"
#include "cell.h"
#include "../common/net.h"

typedef struct tm_chan tm_chan;

enum
{
    TM_CH_ERR = -1,
    TM_CH_TLS = 0, /* TLS handshake */
    TM_CH_VERSIONS_WAIT,
    TM_CH_CERTS_WAIT, /* client: awaiting the responder CERTS */
    TM_CH_CHALLENGE_WAIT,
    TM_CH_NETINFO_WAIT, /* responder: awaiting the initiator NETINFO */
    TM_CH_OPEN
};

/* Client side. expected_ed25519 = the identity key from the consensus
   (mandatory for channels to relays). */
tm_chan * tm_chan_new_client (tm_tls * tls, const uint8_t expected_ed25519[32]);
/* Responder (mock relay): certs_body = ready CERTS cell (types 4, 5). */
tm_chan * tm_chan_new_responder (tm_tls * tls, const uint8_t * certs_body,
                                 size_t certs_len);

/* Call when the fd is ready (or in a short poll loop). Returns state. */
int tm_chan_pump (tm_chan * c);
/* current state (enum above) */
int  tm_chan_state (tm_chan * c);
void tm_chan_set_peer_ipv4 (tm_chan * c,
                            uint32_t  addr); /* tm_ip4_parse-style value */
/* Build a NETINFO cell body (pure; asserted byte-exact by the ADR-001
 * regression in tests/unit/test_channel.c): TIME(4)|ATYPE|ALEN|ADDRESS|
 * N_OTHER. is_server sends the real epoch in TIME, a client zeroed TIME
 * (docs/torspec/spec/tor-spec/negotiating-channels.md#NETINFO-cells);
 * peer_addr is the in_addr-style value from tm_ip4_parse and its wire
 * octets come out in textual order. Returns the body length: 11 with an
 * address, 7 without (docs/decisions/ADR-001-netinfo-other-addr.md). */
int tm_netinfo_body (uint8_t out[11], int is_server, uint32_t now_sec,
                     uint32_t peer_addr);
/* negotiated link version, once the VERSIONS exchange is done */
int tm_chan_link_ver (tm_chan * c);
/* the underlying socket */
tm_sock tm_chan_fd (tm_chan * c);

/* After OPEN: cell queues. */
int tm_chan_send_cell (tm_chan * c, uint32_t circid, uint8_t cmd,
                       const void * body, size_t blen);
/* 1 = cell popped into out; 0 = none; -1 = error. */
int tm_chan_next_cell (tm_chan * c, tm_cell * out);

/* close the socket and release the channel */
void     tm_chan_free (tm_chan * c);
uint32_t tm_chan_new_circid (
    tm_chan * c); /* client: MSB=1 (link4); CircID rules:
                     docs/torspec/spec/tor-spec/cell-packet-format.md#circid */
#endif
