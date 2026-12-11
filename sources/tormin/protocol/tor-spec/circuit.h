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

/* empty client circuit (0 hops). Returns circuit, NULL on OOM. */
tm_circuit * tm_circuit_new_client (void);
/* release hops and key material: circ (inout: freed, may be NULL). */
void tm_circuit_free (tm_circuit * circ);
/* append a hop: circ (inout: hop added), keys (in: ntor keys blob), id20
 * (in: 20-byte identity digest, may be NULL). 0, -1 full/OOM. */
int tm_circuit_append_hop (tm_circuit *  circ,
                           const uint8_t keys[TM_NTOR_KEYS_LEN],
                           const uint8_t id20[20]);
/* number of hops so far: circ (in). */
int tm_circuit_nops (const tm_circuit * circ);
/* Full 20-byte running digest at hop (1-based) of circ (in): dir
 * 0=d_send, 1=d_recv, 2=d_recv_fwd (relay side in), 3=d_bwd_send (relay
 * side out); out (out: 20 bytes). 0 ok, -1 bad hop.
 * For authenticated SENDME digests
 * (docs/torspec/spec/tor-spec/flow-control.md#sendme-message-format). */
int tm_circuit_digest_at (const tm_circuit * circ, int hop, int dir,
                          uint8_t out[20]);

/* Seal an end-to-end relay cell: build the envelope, stamp the digest
 * with the destination hop state (Df_dest), apply layers Kf_dest..Kf_1.
 * circ (inout: keystreams/digest advance), data (in: dl bytes); body_out
 * (out: the 509-byte cell body appended). RELAY_EARLY choice is at the
 * caller. 0, -1 on bad hop or crypto failure.
 * Kf/Kb/Df/Db layers: docs/torspec/spec/tor-spec/setting-circuit-keys.md */
int tm_circuit_wrap (tm_circuit * circ, int dest_hop /*1-based*/, uint8_t cmd,
                     uint16_t streamid, const void * data, size_t dl,
                     tm_buf * body_out);

/* A RECEIVED backward cell (channel level): circ (inout) peel Kb_1..Kb_N
 * with digest verification; body (in: len bytes), from_hop (out: the
 * originating hop, 1-based), plain_out (out: 509 bytes). Returns 1, 0 if
 * unrecognized, -1 on error. */
int tm_circuit_unwrap_back (tm_circuit * circ, const uint8_t * body, size_t len,
                            int * from_hop, uint8_t * plain_out /*509*/);

/* Cells whose destination lives beyond the last hop (the onion service on a
 * joined rendezvous circuit): stamp nothing, apply Kf_n..Kf_1 (circ inout)
 * to body509 (in/out: 509 bytes, ciphered in place) the caller already
 * sealed end-to-end
 * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:111-117).
 * Returns 0, -1 on cipher failure. */
int tm_circuit_layer_forward (tm_circuit * circ, uint8_t * body509);
/* tm_circuit_unwrap_back, but the fully stripped body is always written to
 * plain_out (out) even when no hop recognizes it: cells sealed beyond the
 * last hop (the service on a joined circuit) must reach the end-to-end
 * layer after the circuit streams have advanced (docs/torspec/spec/rend-
 * spec/rendezvous-protocol.md:114-116). Returns 1 recognized (from_hop
 * set), 0 stripped-but-unrecognized, -1 error. */
int tm_circuit_unwrap_back_ex (tm_circuit * circ, const uint8_t * body,
                               size_t len, int * from_hop, uint8_t * plain_out);

/* ---- relay side (mock/integration) ----
   One layer: the handshake keys with the client (keys: in, the keys[92]
   blob of ntor_server_handle). Returns circuit, NULL on failure.
   Encapsulates downstream circuits via ->down. */
tm_circuit * tm_circuit_new_relay_side (const uint8_t keys[TM_NTOR_KEYS_LEN]);
/* Peels Kf_self (circ inout): 1=this layer recognized (plaintext in
 * plain_out), 0=pass-through (body in/out modified = layer removed),
 * -1 error. len must be 509. */
int tm_circuit_relay_recv_fwd (tm_circuit * circ, uint8_t * body, size_t len,
                               uint8_t * plain_out, int * recognized);
/* Apply the Kb layer on a backward cell (originated here or below): circ
 * (inout), body (in/out: 509 bytes). originated (in): stamps the digest
 * with the Db state (true) before ciphering. 0, -1 on failure. */
int tm_circuit_relay_send_back (tm_circuit * circ, uint8_t * body, size_t len,
                                int originated);

#endif
