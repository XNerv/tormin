/**
 * @file
 * @brief Internal contract between the session core (client.c) and the circuit
 * builder (build.c); not public API.
 * Holds the shared struct bodies (tm_stream, tm_client) plus the session-core
 * helpers the builder reuses: pump_once, wait_pred, send_relay, next_stream_id.
 * include/tormin/tormin.h remains the only public surface.
 * Caller must know: every helper runs on the caller thread and pumps the
 * guard channel as a side effect, and the flow-control fields (pack_window,
 * deliv_window, out_data, in_data, trig_fwd, trig_bwd) are shared mutable
 * state implementing the legacy scheme of
 * docs/torspec/spec/tor-spec/flow-control.md -- windows count DATA-bearing
 * cells only, and the prop289 trigger digests refresh every 100th cell. */
#include "../common/proto.h"
#ifndef TORMIN_INTERNAL_CLIENT_H
#define TORMIN_INTERNAL_CLIENT_H
#include "client.h"
#include "channel.h"
#include "circuit.h"
#include "../dir-spec/bootstrap.h"
#include "tls.h"

struct tm_stream
{
    /** @brief Owning client; set at stream open and used by
     * read/write/eof/close to pump and send. */
    tm_client * owner;
    /** @brief StreamID handed out by next_stream_id at open; the
     * circuit-level id 0 is never assigned to a stream. */
    uint16_t sid;
    /** @brief Stream state: 0 new, 1 CONNECTED, 2 remote END seen; the
     * documented 3 (closed) is never assigned -- closing frees the stream. */
    int state; /* 0=new, 1=connected, 2=remote END, 3=closed */
    /** @brief Buffered inbound DATA awaiting tm_stream_read; appended only
     * while the stream has not seen END. */
    tm_buf rx;
    /** @brief Last END reason byte: the received first data byte (empty END
     * means REASON_MISC) or a locally synthesized exit-policy reason. */
    int end_reason;
    /** @brief Next stream in the singly linked list rooted at
     * tm_client.streams. */
    struct tm_stream * next;
};

struct tm_client
{
    /** @brief Borrowed bootstrap state whose consensus the builder reads;
     * set once at tm_client_new, never owned. */
    tm_bootstrap * boot;
    /** @brief Client TLS context created at tm_client_new and freed at
     * tm_client_free; owned. */
    tm_tlsctx * tlsctx;
    /** @brief The single channel to the guard; set when the channel opens,
     * owned and freed on teardown. */
    tm_chan * chan; /* single channel to the guard */
    /** @brief The live client circuit, or NULL before the build and after
     * teardown. */
    tm_circuit * circ;
    /** @brief Consensus relays chosen for guard, middle and exit (indices
     * 0..2) by tm_client_build. */
    tm_cons_relay * hops[3];
    /** @brief Microdescriptors of the three hops; owned, freed at
     * tm_client_free and replaced per build attempt. */
    tm_microdesc md[3];
    /** @brief Circuit id on the guard channel, assigned with
     * tm_chan_new_circid at build; 0 means no circuit. */
    uint32_t circid;
    /** @brief Circuit liveness flag: set when CREATE2 and both EXTENDs
     * succeed, cleared by teardown and protocol violations; gates every
     * send. */
    int up;
    /** @brief Next StreamID to hand out; starts at 1 and skips 0 so the
     * circuit-level id is never issued. */
    uint16_t next_sid;
    /** @brief Relay cells sent since the last SENDME credit; reset to 0 when
     * a verified SENDME re-arms the package window. */
    /** @brief DATA-bearing relay cells accepted off the circuit (counted
     * once per handled DATA). */
    uint64_t sent_cells, recv_cells;
    /** @brief Package window: DATA-bearing cells we may still send, armed to
     * TM_CIRC_WINDOW by the builder, decremented per outbound DATA and
     * credited 100 per verified SENDME. */
    /** @brief Deliver window: DATA-bearing cells we may still accept; at
     * zero the client sends a SENDME v1 and re-arms to the increment. */
    uint32_t pack_window, deliv_window;
    /** @brief Outbound DATA-cell counter; the forward trigger digest
     * refreshes every 100th value. */
    /** @brief Inbound DATA-cell counter; the backward trigger digest
     * refreshes every 100th value. */
    uint32_t out_data, in_data;
    /** @brief prop289 trigger digest (20 bytes) over our outbound DATA;
     * compared against the SENDME v1 body we receive, mismatch tears down. */
    /** @brief prop289 trigger digest (20 bytes) over inbound DATA; echoed in
     * the SENDME v1 we send to credit the peer. */
    uint8_t trig_fwd[20], trig_bwd[20];
    /** @brief StreamID of the pending RESOLVE; RESOLVED cells with any other
     * id are ignored. */
    uint16_t res_sid; /* pending RESOLVE streamID */
    /** @brief Head of the singly linked list of open streams; tm_stream_open
     * links in, tm_stream_close unlinks. */
    struct tm_stream * streams;
    /** @brief EXTENDED2 capture flag for the builder: set when
     * handle_relay_cell stashes the body, cleared before each EXTEND2,
     * polled by wait_pred. */
    int ext2_done; /* EXTENDED2 capture for builder */
    /** @brief Captured EXTENDED2 body (HLEN(2)|HDATA), stashed by
     * handle_relay_cell for the builder ntor finish. */
    uint8_t ext2[EXT2_BODY_BUF];
    /** @brief Bytes captured in ext2; the builder requires at least 2 + HLEN
     * before parsing. */
    size_t ext2_len;
    /** @brief RESOLVED-parsed flag for the pending RESOLVE; the wait_pred
     * predicate of resolve_want. */
    int res_done;
    /** @brief IPv4 octets of the captured A answer; meaningful when res_type
     * is 4. */
    uint8_t res_ip[4];
    /** @brief RESOLVE capture kind: 4 A record, 0 PTR hostname, -1 error or
     * no usable answer; -2 is a transient no-answer-seen marker during
     * parsing. */
    int res_type; /* RESOLVE capture */
    /** @brief Captured PTR hostname answer bytes; meaningful when res_type
     * is 0. */
    uint8_t res_name[256];
    /** @brief Byte length of res_name; tm_client_resolve_ptr refuses names
     * that do not fit cap. */
    size_t res_name_len;
};

/* session-core helpers reused by the builder */
/** @brief Run one pump of the client event loop: drive the channel machine,
 * drain cells through handle_relay_cell, then idle-poll the socket.
 * @param cli Channel pumped and dispatch driven (in/out; pending cells
 *            consumed, up cleared on protocol violations).
 * @param wait_ms Idle poll slice (in; milliseconds to wait for socket data; 0 =
 *                nonblocking).
 * @return 0 while the circuit is up; -1 with no channel, on a hard channel
 * error, or once the circuit is down. */
int pump_once (tm_client * cli, int wait_ms);
/** @brief Pump the client until a polled flag is set or the budget dies.
 * @param cli Client pumped (in/out; cells consumed each round).
 * @param pred Flag polled between pumps (in; read-only here, set elsewhere).
 * @param timeout_ms Budget (in; milliseconds).
 * @return 0 when *pred became set; -1 on timeout; -2 when pump_once reported
 * an error. */
int wait_pred (tm_client * cli, int * pred, int timeout_ms);
/** @brief Wrap one relay cell onto the circuit and send it on the channel,
 * counting it and accounting the package window when it is DATA.
 * @param cli Circuit wrapped through and channel sent on (in/out; sent_cells,
 *            pack_window and trig_fwd updated for DATA).
 * @param cmd Relay command (in; TM_RELAY_* value).
 * @param dest_hop Wrap target hop (in; 1-based, as tm_circuit_wrap expects;
 *                 callers pass the current last hop).
 * @param sid StreamID inside the relay frame (in; 0 for circuit-level).
 * @param data Relay payload (in; dl bytes).
 * @param dl Payload size (in; bytes).
 * @param early Cell-kind switch (in; 1 sends RELAY_EARLY, 0 sends RELAY).
 * @return 0 once the cell is queued on the channel; -1 when the circuit is
 * down or wrapping or the send fails. */
int send_relay (tm_client * cli, int cmd, int dest_hop, uint16_t sid,
                const void * data, size_t dl, int early);
/** @brief Hand out the next StreamID and advance the counter, never issuing the
 * circuit-level id 0.
 * @param cli Counter advanced (in/out; wraps to 1 past the last id without
 *            checking liveness).
 * @return The issued StreamID (never 0; ids recycle after wraparound). */
uint16_t next_stream_id (tm_client * cli);
#endif
