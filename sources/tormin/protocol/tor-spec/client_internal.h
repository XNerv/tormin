/**
 * @file
 * @brief Internal contract between the session core (client.c) and the circuit
 * builder (build.c); not public API.
 * Holds the shared struct bodies (tm_stream, tm_client) plus the session-core
 * helpers the builder reuses: pump_once, wait_pred, send_relay, next_stream_id.
 * include/tormin/tormin.h remains the only public surface.
 * Caller must know: helpers run on the caller thread. pump_once and wait_pred
 * pump the guard channel, send_relay sends without pumping, and next_stream_id
 * only advances the counter. The flow-control fields (pack_window,
 * deliv_window, out_data, in_data, trig_fwd, trig_bwd) are shared mutable state
 * implementing the legacy scheme of
 * docs/torspec/spec/tor-spec/flow-control.md -- windows count DATA-bearing
 * cells only, and the prop289 trigger digests refresh every 100th DATA cell.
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
 * @brief Internal stream layout shared by client.c and the public wrapper.
 */
struct tm_stream
{
    /**
     * @brief Owning client; set at stream open. read/write/close use it to
     * pump or send; eof only queries the stream state and buffer.
    */
    tm_client * owner;

    /**
     * @brief StreamID handed out by next_stream_id at open; the
     * circuit-level id 0 is never assigned to a stream.
    */
    uint16_t sid;

    /**
     * @brief Stream state: 0 new, 1 CONNECTED, 2 remote END seen; the
     * documented 3 (closed) is never assigned -- closing frees the stream.
    */
    int state;

    /**
     * @brief Buffered inbound DATA awaiting tm_stream_read; appended only
     * while the stream has not seen END.
    */
    tm_buf rx;

    /**
     * @brief Last END reason byte: the received first data byte (empty END
     * means REASON_MISC) or a locally synthesized exit-policy reason.
    */
    int end_reason;

    /**
     * @brief Next stream in the singly linked list rooted at
     * tm_client.streams.
    */
    struct tm_stream * next;
};

/**
 * @brief Internal client layout shared by client.c and build.c.
 */
struct tm_client
{
    /**
     * @brief Borrowed bootstrap state whose consensus the builder reads;
     * set once at tm_client_new, never owned.
    */
    tm_bootstrap * boot;

    /**
     * @brief Client TLS context created at tm_client_new and freed at
     * tm_client_free; owned, and NULL when context creation fails, including
     * when no TLS backend is available.
    */
    tm_tlsctx * tlsctx;

    /**
     * @brief The single channel to the guard; set when the channel opens,
     * owned and freed on teardown.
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
     * @brief Circuit id on the guard channel, assigned with
     * tm_chan_new_circid at build; 0 means no circuit.
    */
    uint32_t circid;

    /**
     * @brief Circuit liveness flag: set after the first hop is appended so
     * EXTEND2 sends can proceed, then cleared by teardown, a later extension
     * failure, or selected protocol violations. Gates send_relay and stream
     * DATA/END sends; channel setup and DESTROY are separate.
    */
    int up;

    /**
     * @brief Next StreamID to hand out; starts at 1 and skips 0 so the
     * circuit-level id is never issued.
    */
    uint16_t next_sid;

    /**
     * @brief Relay-cell counters.
     * sent_cells counts send_relay calls that reached the channel-send step,
     * including failed sends, and is reset on the circuit-level SENDME credit
     * path; recv_cells counts DATA cells handled for a known stream.
    */
    uint64_t sent_cells, recv_cells;

    /**
     * @brief Package and deliver windows for DATA-bearing cells.
     * pack_window is armed to TM_CIRC_WINDOW by the builder, decremented per
     * outbound DATA only while nonzero, and credited TM_SENDME_INCR on the
     * circuit-level SENDME credit path (including version 0 and short bodies;
     * stream-level SENDME is ignored). deliv_window is decremented for handled
     * inbound DATA while the stream is not ENDed; at zero and while up, the
     * client sends a SENDME v1 and re-arms to TM_SENDME_INCR.
    */
    uint32_t pack_window, deliv_window;

    /**
     * @brief Outbound and inbound DATA-cell counters.
     * out_data counts successfully sent DATA cells; in_data counts handled
     * inbound DATA cells while the stream is not ENDed. Each counter schedules
     * its corresponding rolling-digest snapshot every TM_SENDME_INCR cells.
    */
    uint32_t out_data, in_data;

    /**
     * @brief prop289 rolling-digest snapshots (20 bytes each).
     * trig_fwd is captured from the outbound forward chain every 100th sent
     * DATA cell and compared with received SENDME v1 bodies; a mismatch tears
     * down the circuit. trig_bwd is captured from the inbound backward chain
     * every 100th handled DATA cell and echoed in the SENDME v1 sent to credit
     * the peer. The chains can also advance for non-DATA relay cells.
    */
    uint8_t trig_fwd[20], trig_bwd[20];

    /**
     * @brief StreamID of the pending RESOLVE; RESOLVED cells with any other
     * id are ignored.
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
     * handle_relay_cell stashes the body, cleared before each EXTEND2,
     * polled by wait_pred.
    */
    int ext2_done;

    /**
     * @brief Captured EXTENDED2 body (HLEN(2)|HDATA), stashed by
     * handle_relay_cell for the builder ntor finish.
    */
    uint8_t ext2[EXT2_BODY_BUF];

    /**
     * @brief Bytes captured in ext2; the builder requires at least 2 + HLEN
     * before parsing.
    */
    size_t ext2_len;

    /**
     * @brief RESOLVED-processed flag for the pending RESOLVE; set after a
     * matching RESOLVED is handled even when no usable answer was parsed, and
     * polled as the wait_pred predicate of resolve_want.
    */
    int res_done;

    /**
     * @brief IPv4 octets of the captured A answer; meaningful when res_type
     * is 4.
    */
    uint8_t res_ip[4];

    /**
     * @brief RESOLVE capture kind: 4 A record, 0 PTR hostname, -1 error or
     * no usable answer; -2 is a transient no-answer-seen marker during
     * parsing.
    */
    int res_type;

    /**
     * @brief Captured PTR hostname answer bytes; meaningful when res_type
     * is 0.
    */
    uint8_t res_name[256];

    /**
     * @brief Byte length of res_name; tm_client_resolve_ptr refuses names
     * that do not fit cap.
    */
    size_t res_name_len;
};

/* session-core helpers reused by the builder */

/**
 * @brief Run one pump of the client event loop: drive the channel machine,
 * drain cells through handle_relay_cell, then idle-poll the socket.
 * @param cli Channel pumped and dispatch driven (in/out; pending cells
 *            consumed, up cleared on protocol violations).
 * @param wait_ms Idle poll slice (in; milliseconds to wait for socket data;
 *                a nonpositive value skips the socket wait). At most 100000
 *                queued cells are drained per call.
 * @return 0 while the circuit is up; -1 with no channel, on a hard channel
 * error, or once the circuit is down.
*/
int pump_once (tm_client * cli, int wait_ms);

/**
 * @brief Pump the client until a polled flag is set or the budget dies.
 * @param cli Client pumped (in/out; cells consumed each round).
 * @param pred Flag polled between pumps (in/out through pumped dispatch;
 *             wait_pred itself does not assign *pred).
 * @param timeout_ms Budget (in; milliseconds).
 * @return 0 when *pred is nonzero, including on entry; -1 on timeout; -2 when
 * pump_once reported an error.
*/
int wait_pred (tm_client * cli, int * pred, int timeout_ms);

/**
 * @brief Wrap one relay cell onto the circuit and send it on the channel,
 * counting each send attempt and accounting the package window for DATA.
 * @param cli Circuit wrapped through and channel sent on (in/out; sent_cells is
 *            updated for every command after the send attempt; pack_window and
 *            trig_fwd are updated only after a successful DATA send).
 * @param cmd Relay command (in; TM_RELAY_* value).
 * @param dest_hop Wrap target hop (in; 1-based, as tm_circuit_wrap expects;
 *                 callers pass the current last hop).
 * @param sid StreamID inside the relay frame (in; 0 for circuit-level).
 * @param data Relay payload (in; dl bytes; may be NULL when dl is zero).
 * @param dl Payload size (in; bytes).
 * @param early Cell-kind switch (in; nonzero sends RELAY_EARLY, zero sends
 *              RELAY).
 * @return 0 once the cell is queued on the channel; -1 when the circuit is
 * down or wrapping or the send fails.
*/
int send_relay (tm_client * cli, int cmd, int dest_hop, uint16_t sid,
                const void * data, size_t dl, int early);

/**
 * @brief Hand out the next StreamID on an initialized client and advance the
 * counter, never issuing the circuit-level id 0.
 * @param cli Counter advanced (in/out; wraps to 1 past the last id without
 *            checking liveness).
 * @return The issued StreamID (never 0; ids recycle after wraparound).
*/
uint16_t next_stream_id (tm_client * cli);
#endif
