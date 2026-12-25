/**
 * @file
 * @brief Internal header - a Tor TLS channel and the in-protocol handshake of
 * link 3 and link 4.
 * Implements docs/torspec/spec/tor-spec/negotiating-channels.md#negotiating
 * and frames its cells with
 * docs/torspec/spec/tor-spec/cell-packet-format.md#cell-packet-format
 * (sources/tormin/protocol/tor-spec/cell.h). The machine runs TLS (Transport
 * Layer Security) -> VERSIONS (link protocol negotiation) -> CERTS
 * (certificates) -> AUTH_CHALLENGE (authentication challenge) -> NETINFO
 * (network information) -> OPEN. The client and responder take different paths
 * through the middle states. The caller decides when the socket is ready and
 * calls tm_chan_pump(), which returns the state it reached. Parameter
 * directions, ownership, and lifetimes are stated in each block. On successful
 * construction, a channel owns the TLS session it is handed: tm_chan_free()
 * releases that session with the channel.
 */
#ifndef TORMIN_CHANNEL_H
#define TORMIN_CHANNEL_H
#include "tls.h"
#include "cell.h"
#include "../common/net.h"

/**
 * @brief An opaque TLS channel: one session, its handshake state and its byte
 * and cell queues.
 * Created by tm_chan_new_client() or tm_chan_new_responder() and released by
 * tm_chan_free(). The fields live only in
 * sources/tormin/protocol/tor-spec/channel.c - do not dereference this type
 * outside that file.
 * Its state member holds one of the values of the enum below. The constructors
 * initialize it, and the pump and its helpers update it.
 */
typedef struct tm_chan tm_chan;

/**
 * @brief Channel handshake and I/O states.
 *
 * TM_CH_ERR is -1, TM_CH_TLS is 0, and the remaining states are consecutive.
 */
enum
{
    /**
     * @brief Faulted - a handshake, protocol, TLS, or socket failure; the
     * state never leaves here.
     */
    TM_CH_ERR = -1,
    /**
     * @brief TLS handshake in progress - no cells are exchanged yet.
     */
    TM_CH_TLS = 0, /* TLS handshake */
    /**
     * @brief TLS is up and the first VERSIONS exchange is in progress; the
     * peer VERSIONS cell is awaited. The client queues its VERSIONS on entry,
     * while the responder queues its own after receiving the peer cell.
     */
    TM_CH_VERSIONS_WAIT,
    /**
     * @brief Client only - the responder CERTS cell is awaited and then
     * verified.
     */
    TM_CH_CERTS_WAIT, /* client: awaiting the responder CERTS */
    /**
     * @brief Client only - awaiting AUTH_CHALLENGE, or NETINFO if the peer
     * sends no challenge.
     */
    TM_CH_CHALLENGE_WAIT,
    /**
     * @brief Our NETINFO send has been attempted and the peer NETINFO is
     * awaited, in either role. The client also enters this state after
     * attempting its own NETINFO.
     */
    TM_CH_NETINFO_WAIT,
    /**
     * @brief Established - cells may be sent and read.
     */
    TM_CH_OPEN
};

/**
 * @brief Allocate a client channel over an already-wrapped TLS session and
 * initialize its handshake state.
 * @param tls The session to carry (in; non-NULL; on success ownership transfers
 * to the channel, which frees it in tm_chan_free(). On allocation failure the
 * caller retains ownership).
 * @param expected_ed25519 The relay identity key from the consensus (in; 32
 * bytes; NULL is accepted and leaves the stored key zeroed, but callers
 * verifying a relay must supply the expected consensus key).
 * @return The new channel in TM_CH_TLS, or NULL if the allocation failed.
 * @see tm_chan_new_responder(), tm_chan_free().
 */
tm_chan * tm_chan_new_client (tm_tls * tls, const uint8_t expected_ed25519[32]);

/**
 * @brief Allocate the responder side of a channel over an already-wrapped TLS
 * session and initialize its handshake state.
 * @param tls The session to carry (in; non-NULL; on success ownership transfers
 * to the channel, which frees it in tm_chan_free(). On allocation failure the
 * caller retains ownership).
 * @param certs_body A ready CERTS cell payload (in; not copied by the
 * constructor - the channel keeps the pointer until it queues the cell and the
 * caller retains ownership; may be NULL to omit the CERTS cell).
 * @param certs_len Size of certs_body in bytes (in; ignored when certs_body is
 *                  NULL).
 * @return The new responder channel in TM_CH_TLS, or NULL if the allocation
 * failed.
 * @see tm_chan_new_client().
 */
tm_chan * tm_chan_new_responder (tm_tls * tls, const uint8_t * certs_body,
                                 size_t certs_len);

/**
 * @brief Advance the state machine as far as the socket and the peer allow.
 * Call it when the socket handle is ready, or from a short poll loop. For a
 * non-faulted channel, it attempts a pending flush before reading.
 * @param ch The channel (in/out: its state machine is advanced).
 * @return The current state after the attempt: TM_CH_TLS, TM_CH_VERSIONS_WAIT,
 * TM_CH_CERTS_WAIT, TM_CH_CHALLENGE_WAIT, TM_CH_NETINFO_WAIT, TM_CH_OPEN, or
 * TM_CH_ERR. Detected TLS or protocol failures set TM_CH_ERR; a faulted
 * channel answers TM_CH_ERR without touching the socket again. Incomplete
 * cells are not errors, and not every queueing or flushing failure is checked
 * by the pump.
 * @note The initial queued-output flush has an ignored return value; a
 * zero-write or watchdog failure there need not set TM_CH_ERR. Handshake
 * queue-helper failures are also ignored.
 * @note In TM_CH_CHALLENGE_WAIT, a NETINFO received without a preceding
 * AUTH_CHALLENGE is consumed, but the current pump still enters
 * TM_CH_NETINFO_WAIT and waits for another NETINFO before TM_CH_OPEN.
 */
int tm_chan_pump (tm_chan * ch);

/**
 * @brief Read the handshake state without advancing anything.
 * @param ch The channel (in).
 * @return The current state, one of the enum values above.
 */
int tm_chan_state (tm_chan * ch);

/**
 * @brief Record the peer address that our NETINFO will advertise as OTHERADDR.
 * Setting 0 marks the address as unknown, and send_netinfo then queues a
 * 7-byte NETINFO payload instead of an 11-byte payload; the fixed-cell writer
 * pads either payload with zeros to the 509-octet cell body.
 * @param ch The channel (in/out: its peer address and its known-address flag
 *           are set).
 * @param addr An in_addr-style value, as tm_ip4_parse gives it (in; 0 =
 *             unknown). Its four object bytes are copied without byte-order
 *             conversion.
 */
void tm_chan_set_peer_ipv4 (tm_chan * ch,
                            uint32_t  addr); /* tm_ip4_parse-style value */

/**
 * @brief Build a NETINFO payload in an 11-byte buffer.
 * The buffer is zeroed first, then TIME(4) | OTHERADDR(ATYPE(1) | ALEN(1) |
 * AVAL(ALEN)) | NMYADDR(1) is laid out, so the unused tail is already 0.
 * NMYADDR (number of this party's addresses) is zero; the function reads no
 * channel state.
 * @par Spec
 * - TIME is the server's clock, big-endian. A client sends it zeroed to avoid
 *   fingerprinting
 *   (docs/torspec/spec/tor-spec/negotiating-channels.md#NETINFO-cells).
 * - ATYPE 4 with ALEN 4 carries the peer address when peer_addr is nonzero;
 *   ADR-001 requires the client to advertise that observed address
 *   (docs/decisions/ADR-001-netinfo-other-addr.md).
 * @param out Destination (out; 11 bytes; zeroed first, so the tail past the
 *            returned length is 0, not untouched).
 * @param is_server Role (in; nonzero writes now_sec into TIME, zero leaves
 *                  TIME zeroed).
 * @param now_sec Epoch seconds (in; only used when is_server is nonzero).
 * @param peer_addr The peer address (in; tm_ip4_parse-style value; its four
 *                  object bytes are copied to AVAL, and 0 means none).
 * @return The payload length to queue: 11 with an address (ATYPE 4, ALEN 4),
 *         or 7 with ATYPE and ALEN both zero.
 */
int tm_netinfo_body (uint8_t out[11], int is_server, uint32_t now_sec,
                     uint32_t peer_addr);

/**
 * @brief Read the negotiated link protocol version.
 * @param ch The channel (in).
 * @return 3 or 4 after a common supported version is parsed; 0 before
 * negotiation or when no common version was found.
 */
int tm_chan_link_ver (tm_chan * ch);

/**
 * @brief Read the socket handle saved for the channel's TLS session.
 * The descriptor is borrowed and remains caller-owned; neither the channel nor
 * its TLS session closes it. tm_chan_free() frees the session but does not
 * close the socket.
 * @param ch The channel (in).
 * @return The borrowed underlying socket handle, valid while the channel and
 * its TLS session remain alive; the caller retains ownership and closes it.
 */
tm_sock tm_chan_fd (tm_chan * ch);

/**
 * @brief Queue one cell on an established channel and flush opportunistically.
 * @param ch The channel (in/out: its outq grows, and the flush consumes it).
 * @param circid Destination circuit (in; the width is selected by
 * tm_cell_write(), with VERSIONS always using 2 octets).
 * @param cmd Cell command (in: a TM_CMD_* value).
 * @param body Payload (in; blen bytes, copied into the queue; may be NULL only
 * when blen is 0).
 * @param blen Body size (in; bytes; at most 509 for a fixed cell or 65535 for
 *             a variable cell; tm_cell_write() enforces these limits).
 * @return 0 when the cell was queued; -1 if the channel is not OPEN or
 * tm_cell_write() failed, including an allocation failure. The opportunistic
 * flush result is ignored, so 0 does not mean the socket write completed. A
 * failed append can leave a partial cell in outq for the next pump.
 */
int tm_chan_send_cell (tm_chan * ch, uint32_t circid, uint8_t cmd,
                       const void * body, size_t blen);

/**
 * @brief Pop one complete cell from the channel's buffered receive stream.
 * This does not read from the TLS session.
 * @param ch The channel (in/out: the bytes of a complete cell are consumed from
 *           its receive buffer).
 * @param out The cell to fill (out; filled only when the return is 1, and its
 * body is heap memory the caller frees with tm_cell_free(); it is untouched
 * when the return is 0 or -1).
 * @return 1 a cell was popped, 0 nothing complete is buffered yet, -1 the
 * channel is not OPEN. tm_cell_read returns only 0 or 1, so incomplete or
 * malformed framing does not surface as -1 here.
 * @note tm_cell_read() does not check body-buffer allocation failures, so a 1
 * result does not guarantee that the complete body was allocated.
 */
int tm_chan_next_cell (tm_chan * ch, tm_cell * out);

/**
 * @brief Release the channel, its queues, and its owned TLS session.
 * The underlying socket is not closed.
 * @param ch The channel (in/out: freed, may be NULL, in which case nothing is
 *           touched).
 * @warning After a successful tm_chan_new_client() or
 * tm_chan_new_responder() call, the TLS session belongs to the channel: do not
 * call tm_tls_free() afterwards. If construction returned NULL, the caller
 * retains ownership of the session.
 * @see tm_chan_new_client(), tm_chan_new_responder().
 */
void tm_chan_free (tm_chan * ch);

/**
 * @brief Draw a fresh circuit id with the high-order bit set.
 * The implementation uses a 32-bit branch when link4 is set or the random
 * draw is above 0xffff; otherwise it uses a 16-bit branch. Thus a link-3 draw
 * above 0xffff can produce a 32-bit value, while tm_cell_write() emits only
 * the low 16 bits for 2-byte framing.
 *
 * The link-3 specification instead chooses the MSB by comparing public
 * identity keys (a client without a public key may choose any value); this
 * function does not perform that comparison or inspect the channel role.
 * Link 4 requires the initiator's MSB to be 1.
 * @param ch The channel (in; link4 selects the branch; the random draw is
 *           generated inside the function).
 * @return A nonzero id with bit 31 set in the 32-bit branch or bit 15 set in
 * the 16-bit branch. The loop's zero check is redundant after either branch.
 *
 * @par Spec
 * - docs/torspec/spec/tor-spec/create-created-cells.md#choosing-circid
 * - docs/torspec/spec/tor-spec/cell-packet-format.md#circid
 */
uint32_t tm_chan_new_circid (tm_chan * ch);
#endif
