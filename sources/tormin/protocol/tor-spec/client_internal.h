/**
 * @file
 * @brief Internal contract between the session core
 * (sources/tormin/protocol/tor-spec/client.c) and the circuit builder
 * (sources/tormin/protocol/tor-spec/build.c); not public API.
 * Holds the shared struct bodies (tm_stream, tm_client) plus the session-core
 * helpers the builder reuses: pump_once, wait_pred, send_relay, next_stream_id.
 * include/tormin/tormin.h remains the only public surface.
 * Caller must know: helpers run on the caller thread. pump_once and wait_pred
 * pump the guard channel, send_relay queues without pumping, and next_stream_id
 * only advances the counter. The flow-control fields (pack_window,
 * deliv_window, out_data, in_data, trig_fwd, trig_bwd) implement the deprecated
 * legacy circuit-level scheme of
 * docs/torspec/spec/tor-spec/flow-control.md. Windows count DATA-bearing
 * cells only; proposal 289 (authenticated SENDME, a flow-control
 * acknowledgement) trigger snapshots are attempted every 100th DATA cell.
 * Stream-level SENDME and consensus SENDME version negotiation are not
 * implemented in these files.
 */
#include "../common/proto.h"
#ifndef TORMIN_INTERNAL_CLIENT_H
#define TORMIN_INTERNAL_CLIENT_H
#include "client.h"
#include "channel.h"
#include "circuit.h"
#include "../dir-spec/bootstrap.h"
#include "tls.h"

/**
 * @brief Internal stream layout used by client.c; the public wrapper sees
 * only the opaque tm_stream type.
 * @see sources/tormin/protocol/tor-spec/client.c
 */
struct tm_stream
{
    /**
     * @brief Borrowed client that owns the stream list; set at stream open.
     * tm_stream_read/tm_stream_write/tm_stream_close use it to pump or queue
     * cells; tm_stream_eof only queries the stream state and buffer.
     */
    tm_client * owner;

    /**
     * @brief Host-order StreamID (stream identifier) handed out by
     * next_stream_id at open; the relay codec emits two big-endian octets.
     * Circuit-level id 0 is never assigned on an initialized client.
     */
    uint16_t sid;

    /**
     * @brief Stream state: 0 new, 1 after CONNECTED, 2 after remote END.
     * No closed state is assigned; tm_stream_close frees the stream instead.
     * The handlers assign these values directly and do not reject a later
     * CONNECTED after END.
     */
    int state;

    /**
     * @brief Buffered inbound DATA awaiting tm_stream_read; nonempty DATA is
     * appended only while the stream has not seen END. Append failures are
     * ignored.
     */
    tm_buf rx;

    /**
     * @brief Last END reason octet: the received first payload byte (empty END
     * means REASON_MISC) or a locally synthesized exit-policy reason. This
     * field is diagnostic; tm_stream_close always uses REASON_MISC for a new
     * END.
     */
    int end_reason;

    /**
     * @brief Next stream in the singly linked list rooted at
     * tm_client.streams; the client owns the list and all its nodes.
     */
    struct tm_stream * next;
};

/**
 * @brief Internal client layout shared by client.c and build.c.
 * @see sources/tormin/protocol/tor-spec/client.c
 * @see sources/tormin/protocol/tor-spec/build.c
 */
struct tm_client
{
    /**
     * @brief Borrowed bootstrap state whose consensus the builder reads;
     * set once at tm_client_new, never owned.
     */
    tm_bootstrap * boot;

    /**
     * @brief Client TLS (Transport Layer Security) context created at
     * tm_client_new and freed at tm_client_free; owned, and NULL when context
     * creation fails, including when no TLS backend is available.
     */
    tm_tlsctx * tlsctx;

    /**
     * @brief The single channel to the guard; set when the channel opens,
     * owned and freed on teardown. tm_chan_free() does not close its socket.
     */
    tm_chan * chan;

    /**
     * @brief Owned client circuit, or NULL before allocation and after
     * teardown.
     */
    tm_circuit * circ;

    /**
     * @brief Borrowed consensus rows chosen for guard, middle and exit
     * (indices 0..2) by tm_client_build; boot must outlive them.
     */
    tm_cons_relay * hops[3];

    /**
     * @brief Microdescriptors of the three hops; owned, freed at
     * tm_client_free and replaced after successful path selection.
     */
    tm_microdesc md[3];

    /**
     * @brief Host-order circuit identifier on the guard channel, assigned with
     * tm_chan_new_circid at build; 0 means no circuit. The channel codec emits
     * it big-endian in the link-selected width.
     */
    uint32_t circid;

    /**
     * @brief Circuit liveness flag: set after the first hop is appended so
     * EXTEND2 queueing can proceed, then cleared by teardown, a later extension
     * failure, or selected protocol violations. Gates send_relay and stream
     * DATA/END queueing; channel setup and DESTROY are separate.
     */
    int up;

    /**
     * @brief Next StreamID to hand out; starts at 1 and skips 0 after
     * wraparound. It does not check whether an ID is still in use.
     */
    uint16_t next_sid;

    /**
     * @brief Relay-cell counters.
     * sent_cells counts send_relay calls that reached the channel-send step,
     * including failed sends, and is reset on the circuit-level SENDME credit
     * path; recv_cells counts DATA cells handled for a known stream, including
     * zero-length DATA and DATA received after END.
     */
    uint64_t sent_cells, recv_cells;

    /**
     * @brief Package and deliver windows for DATA-bearing cells; the builder
     * arms both to TM_CIRC_WINDOW (1000).
     * pack_window is decremented per outbound DATA queued successfully while
     * nonzero, and credited TM_SENDME_INCR (100) on accepted circuit-level
     * SENDME paths (including version 0 and short bodies; stream-level SENDME
     * is ignored). deliv_window is decremented for handled inbound DATA while
     * the stream is not ENDed; at zero and while up, the client attempts a
     * SENDME v1 and re-arms to TM_SENDME_INCR. No per-stream window is
     * implemented.
     */
    uint32_t pack_window, deliv_window;

    /**
     * @brief Outbound and inbound DATA-cell counters.
     * out_data counts DATA cells queued successfully; in_data counts handled
     * inbound DATA cells while the stream is not ENDed, including zero-length
     * DATA. Each counter schedules its corresponding rolling-digest snapshot
     * every TM_SENDME_INCR cells; snapshot failures are ignored.
     */
    uint32_t out_data, in_data;

    /**
     * @brief Proposal 289 (authenticated SENDME) rolling-digest snapshots
     * (TM_SHA1_LEN = 20 bytes each).
     * trig_fwd is captured from the outbound forward chain every 100th
     * outbound DATA cell queued successfully and compared with the first 20
     * DATA bytes of a received SENDME v1; a mismatch clears the liveness flag.
     * trig_bwd is captured from the inbound backward chain every 100th
     * accounted inbound DATA cell and used in the attempted SENDME v1 that
     * credits the peer. Snapshot failures are ignored; the chains can also
     * advance for non-DATA relay cells.
     */
    uint8_t trig_fwd[20], trig_bwd[20];

    /**
     * @brief StreamID of the pending or last attempted RESOLVE; RESOLVED cells
     * with any other id are ignored. Only the first matching response is
     * processed.
     */
    uint16_t res_sid;

    /**
     * @brief Head of the singly linked list of linked streams, including new
     * and ENDed streams until close; tm_stream_open links in and
     * tm_stream_close unlinks.
     */
    struct tm_stream * streams;

    /**
     * @brief EXTENDED2 capture flag for the builder: set when
     * handle_relay_cell stashes a fitting body, cleared before each EXTEND2,
     * and polled by wait_pred.
     */
    int ext2_done;

    /**
     * @brief Captured EXTENDED2 payload: HLEN (handshake data length, two
     * big-endian bytes) followed by HDATA (handshake data), stashed by
     * handle_relay_cell for the builder ntor finish. Payloads larger than
     * EXT2_BODY_BUF (512 bytes) are not captured.
     */
    uint8_t ext2[EXT2_BODY_BUF];

    /**
     * @brief Byte count captured in ext2; the builder requires two bytes for
     * HLEN and then 2 + HLEN bytes before parsing.
     */
    size_t ext2_len;

    /**
     * @brief RESOLVED-processed flag for the pending RESOLVE; set after a
     * matching RESOLVED is handled even when no usable answer was parsed, and
     * polled as the wait_pred predicate of resolve_want.
     */
    int res_done;

    /**
     * @brief Four IPv4 octets of the captured A (IPv4 address) answer in
     * network byte order; meaningful when res_type is 4.
     */
    uint8_t res_ip[4];

    /**
     * @brief RESOLVE capture kind after processing: 4 = A (IPv4 address)
     * record, 0 = PTR (reverse DNS) hostname, -1 = error or no usable answer;
     * -2 is a transient no-answer-seen marker during parsing. The driver also
     * initializes this field to 0 before waiting, so res_done determines
     * whether a result is available.
     */
    int res_type;

    /**
     * @brief Captured PTR (reverse DNS) hostname bytes in DNS presentation
     * order, without a terminating NUL; nonempty and at most 255 bytes when
     * res_type is 0.
     */
    uint8_t res_name[256];

    /**
     * @brief Byte length of res_name, excluding any terminating NUL;
     * tm_client_resolve_ptr requires cap >= res_name_len + 1.
     */
    size_t res_name_len;
};

/* session-core helpers reused by the builder */

/**
 * @brief Run one pump of the client event loop: drive the channel machine,
 * unwrap and dispatch matching RELAY cells through handle_relay_cell, handle
 * other cell commands, then idle-poll the socket.
 * @param cli Channel pumped and dispatch driven (in/out; pending cells
 *            consumed; selected protocol violations clear up).
 * @param wait_ms Idle poll slice (in; milliseconds to wait for socket data;
 *                a nonpositive value skips the socket wait). At most 100000
 *                queued cells are examined per call.
 * @return 0 when cli->up remains nonzero after processing; -1 with no channel,
 * tm_chan_next_cell failure, or up cleared.
 * @note tm_chan_pump() and handle_relay_cell() return values are ignored; a
 * relay decode failure alone need not make this function fail.
 */
int pump_once (tm_client * cli, int wait_ms);

/**
 * @brief Pump the client until a polled flag is set or the budget dies.
 * @param cli Client pumped (in/out; cells consumed each round).
 * @param pred Flag polled between pumps (in/out through pumped dispatch;
 *             wait_pred itself does not assign *pred).
 * @param timeout_ms Budget (in; milliseconds; checked after each successful
 *                   pump; the test is elapsed_time > timeout_ms, so a pump can
 *                   overrun it).
 * @return 0 when *pred is nonzero on entry or before a subsequent pump; -1
 * when the post-pump timeout check expires, even if that pump set *pred; -2
 * when pump_once reported an error, which takes precedence over a flag set by
 * that pump.
 */
int wait_pred (tm_client * cli, int * pred, int timeout_ms);

/**
 * @brief Wrap one relay cell onto the circuit and queue it on the channel,
 * counting each send attempt and accounting the package window for DATA.
 * @param cli Circuit wrapped through and channel sent on (in/out; sent_cells is
 *            updated for every command after the send attempt; pack_window,
 *            out_data and trig_fwd are updated only after successful DATA
 *            queueing).
 * @param cmd Relay command (in; TM_RELAY_* value).
 * @param dest_hop Wrap target hop (in; 1-based, as tm_circuit_wrap expects;
 *                 callers pass the current last hop).
 * @param sid Host-order StreamID inside the relay frame (in; 0 for
 *            circuit-level; the codec emits two big-endian octets).
 * @param data Relay payload (in; dl bytes read only during this call; may be
 *             NULL when dl is zero).
 * @param dl Payload size (in; bytes; maximum 498, computed as
 *           TM_RELAY_BODY_LEN - TM_RELAY_HEADER_LEN).
 * @param early Cell-kind switch (in; nonzero selects RELAY_EARLY, zero selects
 *              RELAY).
 * @return 0 once the cell is queued on the channel; -1 when the circuit is
 * down, wrapping fails, or the channel send fails.
 * @note sent_cells increases even when the channel send fails. Underlying
 * relay-buffer append failures are ignored and are not reported as wrap errors.
 */
int send_relay (tm_client * cli, int cmd, int dest_hop, uint16_t sid,
                const void * data, size_t dl, int early);

/**
 * @brief Hand out the next StreamID on an initialized client and advance the
 * counter, never issuing the circuit-level id 0.
 * @param cli Counter advanced (in/out; wraps to 1 past the last id without
 *            checking liveness or whether the id is still in use).
 * @return The issued StreamID (never 0 on an initialized client; ids recycle
 * after wraparound).
 * @note Tor requires a StreamID not currently in use; this allocator does not
 * check active streams (docs/torspec/spec/tor-spec/opening-streams.md#opening).
 */
uint16_t next_stream_id (tm_client * cli);
#endif
