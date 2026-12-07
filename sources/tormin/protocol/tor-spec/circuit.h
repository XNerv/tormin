/* tormin — onion-layer circuits (client side and mock relay side) */
#ifndef TORMIN_CIRCUIT_H
#define TORMIN_CIRCUIT_H
#include <stdint.h>
#include "../common/util.h"
#include "relaymsg.h"
#include "ntor.h" /* TM_NTOR_KEYS_LEN for keys[] params */

#define TM_MAX_HOPS 8

/* Client side: N layers. */
typedef struct tm_circuit tm_circuit;

/* empty client circuit (0 hops) */
tm_circuit * tm_circuit_new_client (void);
/* release hops and key material */
void tm_circuit_free (tm_circuit * c);
/* append a hop: ntor keys blob + its 20-byte identity digest */
int tm_circuit_append_hop (tm_circuit * c, const uint8_t keys[TM_NTOR_KEYS_LEN],
                           const uint8_t id20[20]);
/* number of hops so far */
int tm_circuit_nops (const tm_circuit * c);
/* Full 20-byte running digest at hop (1-based): dir 0=d_send, 1=d_recv,
 * 2=d_recv_fwd (relay side in), 3=d_bwd_send (relay side out).
 * For authenticated SENDME digests
 * (docs/torspec/spec/tor-spec/flow-control.md#sendme-message-format). */
int tm_circuit_digest_at (const tm_circuit * c, int hop, int dir,
                          uint8_t out[20]);

/* Seal an end-to-end relay cell: build the envelope, stamp the digest
 * with the destination hop state (Df_dest), apply layers Kf_dest..Kf_1.
 * out: the 509-byte cell body. RELAY_EARLY choice is at the caller.
 * Kf/Kb/Df/Db layers: docs/torspec/spec/tor-spec/setting-circuit-keys.md */
int tm_circuit_wrap (tm_circuit * c, int dest_hop /*1-based*/, uint8_t cmd,
                     uint16_t streamid, const void * data, size_t dl,
                     tm_buf * body_out);

/* A RECEIVED backward cell (channel level): peel Kb_1..Kb_N with digest
 * verification; returns the originating hop (1-based) and plaintext, 0
 * if unrecognized, -1 on error. */
int tm_circuit_unwrap_back (tm_circuit * c, const uint8_t * body, size_t len,
                            int * from_hop, uint8_t * plain_out /*509*/);

/* Cells whose destination lives beyond the last hop (the onion service on a
 * joined rendezvous circuit): stamp nothing, apply Kf_n..Kf_1 to a body the
 * caller already sealed end-to-end
 * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:111-117). body: 509. */
int tm_circuit_layer_forward (tm_circuit * c, uint8_t * body509);
/* The same idea inbound: peel Kb_1..Kb_N into plain_out with no digest
 * recognition; the caller then opens the end-to-end layer. */
int tm_circuit_strip_back (tm_circuit * c, const uint8_t * body,
                           uint8_t * plain_out);
/* tm_circuit_unwrap_back, but the fully stripped body is always written to
 * plain_out even when no hop recognizes it: cells sealed beyond the last hop
 * (the service on a joined circuit) must reach the end-to-end layer after the
 * circuit streams have advanced (docs/torspec/spec/rend-spec/
 * rendezvous-protocol.md:114-116). Returns 1 recognized (from_hop set),
 * 0 stripped-but-unrecognized, -1 error. */
int tm_circuit_unwrap_back_ex (tm_circuit * c, const uint8_t * body, size_t len,
                               int * from_hop, uint8_t * plain_out);

/* ---- relay side (mock/integration) ----
   One layer: the handshake keys with the client (the keys[92] blob of
   ntor_server_handle). Encapsulates downstream circuits via ->down. */
tm_circuit * tm_circuit_new_relay_side (const uint8_t keys[TM_NTOR_KEYS_LEN]);
/* Peels Kf_self: 1=this layer recognized (plaintext in plain_out),
 * 0=pass-through (body modified = layer removed), -1 error */
int tm_circuit_relay_recv_fwd (tm_circuit * c, uint8_t * body, size_t len,
                               uint8_t * plain_out, int * recognized);
/* Apply the Kb layer on a backward cell (originated here or below).
 * originated: stamps the digest with the Db state (true) before ciphering. */
int tm_circuit_relay_send_back (tm_circuit * c, uint8_t * body, size_t len,
                                int originated);
/* Originates a relay body (EXTENDED2/DATA from the relay to the client),
 * Db-stamped. */
int tm_circuit_relay_stamp (tm_circuit * c, const uint8_t * body509,
                            uint8_t * out509);

/* queue access for forwarding cells to the downstream circuit (mock) */
void tm_circuit_set_down (tm_circuit * c, struct tm_circuit * down);
struct tm_circuit * tm_circuit_get_down (tm_circuit * c);

#endif
