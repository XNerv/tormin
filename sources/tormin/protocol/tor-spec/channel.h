/**
 * @file
 * @brief Internal header - a Tor TLS channel and the in-protocol handshake of
 * link 3 and link 4.
 * Implements docs/torspec/spec/tor-spec/negotiating-channels.md and frames its
 * cells with docs/torspec/spec/tor-spec/cell-packet-format.md (cell.h).
 * The machine runs TLS -> VERSIONS -> CERTS -> AUTH_CHALLENGE -> NETINFO ->
 * OPEN. The caller decides when the socket is ready and calls tm_chan_pump(),
 * which returns the state it reached.
 * Every parameter states its direction as (in), (out) or (in/out), and a
 * channel owns the TLS session it is handed: tm_chan_free() releases that
 * session with the channel. */
#ifndef TORMIN_CHANNEL_H
#define TORMIN_CHANNEL_H
#include "tls.h"
#include "cell.h"
#include "../common/net.h"

/** @brief An opaque TLS channel: one session, its handshake state and its byte
 * and cell queues.
 * Created by tm_chan_new_client() or tm_chan_new_responder() and released by
 * tm_chan_free(). The fields live only in
 * sources/tormin/protocol/tor-spec/channel.c - do not dereference this type
 * outside that file.
 * Its state member holds one of the values of the enum below, and only the
 * pump and its helpers write it. */
typedef struct tm_chan tm_chan;

enum
{
    /** @brief Faulted - a handshake, framing or socket failure, and the
     * state never leaves here. */
    TM_CH_ERR = -1,
    /** @brief TLS handshake in progress - no cells are exchanged yet. */
    TM_CH_TLS = 0, /* TLS handshake */
    /** @brief TLS is up - our VERSIONS is queued and the peer VERSIONS is
     * awaited. */
    TM_CH_VERSIONS_WAIT,
    /** @brief Client only - the responder CERTS cell is awaited and then
     * verified. */
    TM_CH_CERTS_WAIT, /* client: awaiting the responder CERTS */
    /** @brief Client only - awaiting AUTH_CHALLENGE, or NETINFO if the peer
     * sends no challenge. */
    TM_CH_CHALLENGE_WAIT,
    /** @brief Our NETINFO is sent - the peer NETINFO is awaited, in either
     * role.
     * The old note says "responder: awaiting the initiator NETINFO", which
     * covers only one of the two ways in: the pump parks a client here too,
     * after the client has queued its own NETINFO. */
    TM_CH_NETINFO_WAIT, /* responder: awaiting the initiator NETINFO */
    /** @brief Established - both NETINFOs have crossed, cells may be sent
     * and read. */
    TM_CH_OPEN
};

/** @brief Open a client channel over an already-wrapped TLS session and start
 * the handshake.
 * @param tls The session to carry (in: ownership transfers to the channel,
 *            which frees it in tm_chan_free()).
 * @param expected_ed25519 The relay identity key from the consensus (in: 32
 *                         bytes, mandatory for channels to relays - NULL is
 *                         accepted and leaves the stored key zeroed).
 * @return The new channel in TM_CH_TLS, or NULL if the allocation failed.
 * @see tm_chan_new_responder(), tm_chan_free(). */
tm_chan * tm_chan_new_client (tm_tls * tls, const uint8_t expected_ed25519[32]);

/** @brief Open the responder side of a channel over an already-wrapped TLS
 * session.
 * @param tls The session to carry (in: ownership transfers to the channel,
 *            which frees it in tm_chan_free()).
 * @param certs_body A ready CERTS cell payload (in: not copied - the channel
 *                   keeps the pointer until it queues the cell, caller-owned).
 * @param certs_len Its size (in: bytes).
 * @return The new channel in TM_CH_TLS with is_server set, or NULL if the
 * allocation failed.
 * @see tm_chan_new_client(). */
tm_chan * tm_chan_new_responder (tm_tls * tls, const uint8_t * certs_body,
                                 size_t certs_len);

/** @brief Advance the state machine as far as the socket and the peer allow.
 * Call it when the fd is ready, or from a short poll loop. It always retries a
 * pending flush before reading, so a mid-handshake WANT_WRITE cannot strand our
 * VERSIONS, CERTS, AUTH_CHALLENGE or NETINFO in outq.
 * @param ch The channel (in/out: its state machine is advanced).
 * @return The new state: TM_CH_TLS while the TLS handshake is unfinished,
 * then TM_CH_VERSIONS_WAIT, TM_CH_CERTS_WAIT, TM_CH_CHALLENGE_WAIT or
 * TM_CH_NETINFO_WAIT, and TM_CH_OPEN once both NETINFOs have crossed.
 * TM_CH_ERR on any handshake, framing or write failure - and a faulted
 * channel answers TM_CH_ERR without touching the socket again. */
int tm_chan_pump (tm_chan * ch);

/** @brief Read the handshake state without advancing anything.
 * @param ch The channel (in).
 * @return The current state, one of the enum values above. */
int tm_chan_state (tm_chan * ch);

/** @brief Record the peer address that our NETINFO will advertise as
 * other_addr.
 * Setting 0 marks the address as unknown, and send_netinfo then emits the
 * 7-byte body instead of the 11-byte one.
 * @param ch The channel (in/out: its peer address and its known-address flag
 *           are set).
 * @param addr An in_addr-style value, as tm_ip4_parse gives it (in: 0 =
 *             unknown). */
void tm_chan_set_peer_ipv4 (tm_chan * ch,
                            uint32_t  addr); /* tm_ip4_parse-style value */

/** @brief Build a NETINFO cell body in an 11-byte buffer.
 * The buffer is zeroed first, then TIME(4) | ATYPE(1) | ALEN(1) | ADDRESS(ALEN)
 * | N_OTHER(1) is laid out, so the unused tail is already 0. Pure - it reads no
 * channel state.
 * @par Spec
 * - TIME is the server's clock, big-endian. A client sends it zeroed to avoid
 *   fingerprinting
 *   (docs/torspec/spec/tor-spec/negotiating-channels.md#NETINFO-cells).
 * - ATYPE 4 with ALEN 4 carries the peer address, which ADR-001 requires live
 *   relays to see nonzero.
 * @param out Destination (out: 11 bytes; zeroed first, so the tail past the
 *            returned length is 0, not untouched).
 * @param is_server Role (in: nonzero writes now_sec into TIME, zero leaves TIME
 *                  zeroed).
 * @param now_sec Epoch seconds (in: only used when is_server).
 * @param peer_addr The peer address (in: tm_ip4_parse-style value, its wire
 *                  octets go out in textual order, 0 = none).
 * @return The body length to queue: 11 with an address, 7 with ATYPE and
 * ALEN both zero. */
int tm_netinfo_body (uint8_t out[11], int is_server, uint32_t now_sec,
                     uint32_t peer_addr);

/** @brief Read the negotiated link protocol version.
 * @param ch The channel (in).
 * @return 3 or 4 once the VERSIONS exchange is done, 0 before negotiation. */
int tm_chan_link_ver (tm_chan * ch);

/** @brief Read the socket the channel's TLS session runs on.
 * The descriptor stays owned by the session - do not close it here;
 * tm_chan_free() frees the session but does not close the socket either.
 * @param ch The channel (in).
 * @return The underlying socket, valid for the life of the channel. */
tm_sock tm_chan_fd (tm_chan * ch);

/** @brief Queue one cell on an established channel and flush opportunistically.
 * @param ch The channel (in/out: its outq grows, and the flush consumes it).
 * @param circid Destination circuit (in: 4 octets on link4, 2 on link3 - ch's
 *               negotiated version picks the width).
 * @param cmd Cell command (in: a TM_CMD_* value).
 * @param body Payload (in: blen bytes, copied into the queue).
 * @param blen Its size (in: bytes).
 * @return 0 when queued - a partial write leaves the rest in outq for the
 * next pump. -1 if the channel is not OPEN or the framing refused the cell. */
int tm_chan_send_cell (tm_chan * ch, uint32_t circid, uint8_t cmd,
                       const void * body, size_t blen);

/** @brief Pop one received cell from an established channel.
 * @param ch The channel (in/out: the bytes of a complete cell are consumed from
 *           its receive buffer).
 * @param out The cell to fill (out: filled only when the return is 1, its body
 *            is heap memory the caller frees with tm_cell_free()).
 * @return 1 a cell was popped, 0 nothing complete is buffered yet, -1 the
 * channel is not OPEN. tm_cell_read returns only 0 or 1, so a framing
 * failure does not surface as -1 here. */
int tm_chan_next_cell (tm_chan * ch, tm_cell * out);

/** @brief Close the socket and release the channel together with everything it
 * owns.
 * @param ch The channel (in/out: freed, may be NULL, in which case nothing is
 *           touched).
 * @warning A TLS session passed to tm_chan_new_client() or
 * tm_chan_new_responder() becomes owned by the channel: do not call
 * tm_tls_free() afterwards; tm_chan_free() has already released it.
 * @see tm_chan_new_client(), tm_chan_new_responder(). */
void tm_chan_free (tm_chan * ch);

/** @brief Draw a fresh circuit id with the initiator bit set.
 * Both widths set the high bit, not only link4: a channel on link 4 (and a link
 * 3 draw whose random value is above 0xffff) returns a 32-bit id with bit 31
 * set, an ordinary link 3 draw returns a 16-bit id with bit 15 set. The old
 * note "MSB=1 (link4)" left the second branch out.
 * @param ch The channel (in: its link4 flag picks the id width).
 * @return A fresh circuit id, never 0 - the draw repeats until it is
 * nonzero. */
uint32_t tm_chan_new_circid (tm_chan * ch);
#endif
