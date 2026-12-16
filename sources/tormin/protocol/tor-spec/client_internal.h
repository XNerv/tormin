/* tormin — internal shared definitions between the session core
 * (client.c) and the circuit builder (build.c). NOT public API. */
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
    tm_client *        owner;
    uint16_t           sid;
    int                state; /* 0=new, 1=connected, 2=remote END, 3=closed */
    tm_buf             rx;
    int                end_reason;
    struct tm_stream * next;
};

struct tm_client
{
    tm_bootstrap *  boot;
    tm_tlsctx *     tlsctx;
    tm_chan *       chan; /* single channel to the guard */
    tm_circuit *    circ;
    tm_cons_relay * hops[3];
    tm_microdesc    md[3];
    uint32_t        circid;
    int             up;
    uint16_t        next_sid;
    uint64_t        sent_cells, recv_cells;
    /* legacy circuit flow control (docs/torspec/spec/tor-spec/flow-control.md):
     * windows count DATA-bearing cells only; prop289 trigger digests every
     * 100th cell */
    uint32_t           pack_window, deliv_window;
    uint32_t           out_data, in_data;
    uint8_t            trig_fwd[20], trig_bwd[20];
    uint16_t           res_sid; /* pending RESOLVE streamID */
    struct tm_stream * streams;
    int                ext2_done; /* EXTENDED2 capture for builder */
    uint8_t            ext2[EXT2_BODY_BUF];
    size_t             ext2_len;
    int                res_done;
    uint8_t            res_ip[4];
    int                res_type; /* RESOLVE capture */
    uint8_t            res_name[256];
    size_t             res_name_len;
};

/* session-core helpers reused by the builder */
/* run a single pump of the client event loop: cli (inout: channel cells
 * consumed), wait_ms (in: idle poll slice). 0 while the circuit is up,
 * -1 on error. */
int pump_once (tm_client * cli, int wait_ms);
/* pump cli (inout) until *flag (in: polled predicate) is set or
 * timeout_ms (in) elapses. 0 set, -1 timeout, -2 pump error. */
int wait_pred (tm_client * cli, int * pred, int timeout_ms);
/* wrap and send one relay cell on cli (inout): cmd/dest_hop/sid (in),
 * data (in: dl bytes), early (in: 1 -> RELAY_EARLY). 0, -1. */
int send_relay (tm_client * cli, int cmd, int dest_hop, uint16_t sid,
                const void * data, size_t dl, int early);
/* next streamID for this client: cli (inout: counter advances). Never 0. */
uint16_t next_stream_id (tm_client * cli);
#endif
