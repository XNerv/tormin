/**
 * @file
 * @brief Onion-layer circuits: the client side and a mock relay side.
 * Every relay cell moved through these calls is a TM_RELAY_BODY_LEN (509) byte
 * body; a function that receives one says so, and refuses any other length
 * where it checks the count.
 * Hops are numbered from 1: hop 1 is the first appended, hop n the last, and 0
 * is never a valid hop index.
 * Each hop carries two rolling AES-128-CTR streams, Kf forward and Kb backward,
 * and four SHA-1 chains: d_send (Df, client to hop), d_recv (Db, hop to
 * client), d_recv_fwd (Df again, a relay reading forward cells in) and
 * d_bwd_send (Db again, a relay stamping its own replies). The counter moves on
 * by 509 bytes for each successful 509-byte cipher call and is never reset per
 * cell (docs/torspec/spec/tor-spec/preliminaries.md, ADR-007); a chain advances
 * only for a cell that starts or ends at that hop, so an unrecognized forwarded
 * cell leaves it untouched (docs/torspec/spec/tor-spec/relay-cells.md).
 * Ownership: no function here keeps a pointer a caller passed in. The hop
 * copies the key bytes and the identity digest it needs and reads the rest only
 * for the duration of the call; buffers stay the caller's. Unless a parameter
 * explicitly permits NULL, pointer arguments must be valid and output arrays
 * must have the stated capacity; the implementation does not NULL-check them.
 * @note Implementation caveat: check_digest() returns -1 when cloning fails,
 * but its callers use a nonzero test. A clone failure is therefore currently
 * reported as recognition by tm_circuit_unwrap_back, tm_circuit_unwrap_back_ex
 * and tm_circuit_relay_recv_fwd; this is not a successful digest match and
 * remains an implementation issue.
 * @note Implementation caveat: hop_from_keys() ignores tm_md_update() failures,
 * and a cipher-allocation failure after digest allocation leaves those digest
 * states in an uncounted hop that tm_circuit_free() does not release. A counted
 * hop therefore does not prove that every digest update succeeded.
 * @par Spec
 * - docs/torspec/spec/tor-spec/routing-relay-cells.md: which keys each layer
 *   uses, in which order, in both directions.
 * - docs/torspec/spec/tor-spec/setting-circuit-keys.md: where Df, Db, Kf and
 *   Kb come from.
*/
#ifndef TORMIN_CIRCUIT_H
#define TORMIN_CIRCUIT_H
#include <stdint.h>
#include "../common/util.h"
#include "relaymsg.h"
#include "ntor.h" /* TM_NTOR_KEYS_LEN for keys[] params */

/**
 * @brief Upper bound on the hop layers a single circuit can hold.
*/
#define TM_MAX_HOPS 8

/**
 * @brief One circuit's onion layers; the client side stacks N of them.
 * The layout is private to circuit.c: a client/relay flag, an array of
 * TM_MAX_HOPS hop states, the number of hops in use and a downstream link. A
 * client circuit starts with 0 layers and grows one at a time with
 * tm_circuit_append_hop(); a relay-side instance is built with exactly 1,
 * its own layer against the client.
*/
typedef struct tm_circuit tm_circuit;

/**
 * @brief Create a client-side circuit with no hops yet.
 * The structure is allocated zeroed and flagged as the client side: no
 * handshake, no hop state, nothing on the wire. The hop count starts at 0.
 * @return The circuit, or NULL when the allocation fails.
*/
tm_circuit * tm_circuit_new_client (void);

/**
 * @brief Release a circuit: every hop's cipher streams and digest chains, then
 * the circuit itself.
 * Only hops included in the circuit's hop count are visited; a failed append
 * does not increment that count.
 * @param circ The circuit (in/out: freed; NULL is ignored).
*/
void tm_circuit_free (tm_circuit * circ);

/**
 * @brief Append one hop layer to a client circuit, derived from a finished
 * handshake.
 * The blob fills the new hop's two ciphers and seeds its four digest chains; Df
 * seeds d_send and d_recv_fwd, Db seeds d_recv and d_bwd_send. The hop count
 * grows only after the derivation succeeded.
 * @param circ The client circuit (in/out: the new hop is appended at index n;
 *             must be non-NULL; a full circuit is rejected).
 * @param keys The handshake key blob Df(20)|Db(20)|Kf(16)|Kb(16)|nonce(20) (in:
 *             92 bytes, read only for the call).
 * @param id20 The hop's identity digest (in: 20 bytes; may be NULL, which
 *             leaves the field zeroed).
 * @return 0 when the hop was added; -1 when the circuit already holds
 * TM_MAX_HOPS hops, or -1 when a cipher stream or digest state could not be
 * allocated (then the hop is not counted).
*/
int tm_circuit_append_hop (tm_circuit *  circ,
                           const uint8_t keys[TM_NTOR_KEYS_LEN],
                           const uint8_t id20[20]);

/**
 * @brief How many hop layers the circuit carries right now.
 * @param circ The circuit (in).
 * @return The hop count: 0 on a fresh client circuit, 1 on a relay-side one,
 * never more than TM_MAX_HOPS.
*/
int tm_circuit_nops (const tm_circuit * circ);

/**
 * @brief Read the current 20-byte running digest of one hop's chain, for an
 * authenticated RELAY_SENDME.
 * The value is the rolling digest of the cells that started or ended at that
 * hop (docs/torspec/spec/tor-spec/flow-control.md#sendme-message-format).
 * Reading it does not advance any chain: the backend returns the current digest
 * from a clone, so a probe is free of side effects.
 * @param circ The circuit (in; its digest chains stay untouched).
 * @param hop Which hop, 1-based (in).
 * @param dir Chain selector (in): 0 d_send (Df, client to hop), 1 d_recv (Db,
 *            hop to client), 2 d_recv_fwd (relay side, forward cells in),
 *            anything else d_bwd_send (relay side, cells out to the client).
 * @param out The digest (out: 20 bytes).
 * @return 0 on success; -1 when hop falls outside 1..tm_circuit_nops(), or when
 * the backend digest fails.
 * @note dir is not validated: any value other than 0, 1 and 2 selects
 * d_bwd_send, including negative values. Always pass an explicit selector.
*/
int tm_circuit_digest_at (const tm_circuit * circ, int hop, int dir,
                          uint8_t out[20]);

/**
 * @brief Seal a relay cell end-to-end: build the envelope, stamp it with the
 * destination hop's forward digest, then apply the forward layers.
 * @par Pipeline
 * 1. Envelope - the 509-byte body is appended with the recognized field and the
 * digest zeroed (docs/torspec/spec/tor-spec/relay-cells.md).
 * 2. Stamp - the digest field is filled from Df_dest, which advances by the
 * whole body (docs/torspec/spec/tor-spec/relay-cells.md).
 * 3. Layers - the body is ciphered with Kf_dest down to Kf_1, the order the
 * spec gives for a cell leaving the client
 * (docs/torspec/spec/tor-spec/routing-relay-cells.md).
 * @param circ The circuit (in/out: on success the Kf stream of every hop
 *             1..dest_hop and the Df chain of dest_hop advance; on error,
 *             already attempted operations remain applied).
 * @param dest_hop The hop the cell is sealed for, 1-based (in).
 * @param cmd The relay command byte (in; a TM_RELAY_* value). The channel-level
 *            RELAY versus RELAY_EARLY choice is made by the caller.
 * @param streamid The stream id (in: 0 for a circuit-wide command).
 * @param data The payload (in: dl bytes; may be NULL when dl is zero).
 * @param dl The payload size (in: at most 498 bytes, the body minus the 11-byte
 *           header).
 * @param body_out An initialized growable buffer (in/out: the new 509-byte body
 *                 is appended at its current length; a payload larger than 498
 *                 bytes is rejected before anything is appended. A later stamp
 *                 or cipher failure can leave the appended body modified).
 * @return 0 on success; -1 when dest_hop falls outside 1..tm_circuit_nops(),
 * when dl exceeds 498, or when a stamp or cipher step fails. Operations already
 * attempted before an error remain applied to the circuit and body_out.
 * @note tm_relay_encode() ignores individual tm_buf append failures; a growth
 * failure can leave body_out short and is not reported as an allocation error.
 * This is an implementation issue.
*/
int tm_circuit_wrap (tm_circuit * circ, int dest_hop /*1-based*/, uint8_t cmd,
                     uint16_t streamid, const void * data, size_t dl,
                     tm_buf * body_out);

/**
 * @brief Peel a received backward cell hop by hop until the digest check
 * accepts it.
 * @par Pipeline
 * 1. For I = 1..n, decrypt the body with Kb_I, the order the spec sets for a
 * cell arriving at the origin
 * (docs/torspec/spec/tor-spec/routing-relay-cells.md).
 * 2. Only a layer whose recognized field reads zero is tested against the
 * digest at all - the field is a cheap filter on cells that are still encrypted
 * (docs/torspec/spec/tor-spec/relay-cells.md).
 * 3. The first hop whose digest check accepts the cell is treated as the
 * sender, and peeling stops there.
 * @param circ The circuit (in/out: the Kb stream of every layer whose cipher
 *             step is attempted advances; a Db chain advances only on a match).
 * @param body The cell body (in: len bytes).
 * @param len The body size (in; anything but 509 is refused before anything is
 *            touched).
 * @param from_hop The originating hop, 1-based (out: written only on the 1
 *                 return).
 * @param plain_out The body after peeling through the accepted hop (out: 509
 *                  bytes; written only on the 1 return).
 * @return 1 when the digest check accepts the cell (see the clone-failure
 * caveat above), with from_hop and plain_out set; 0 when no hop is accepted,
 * leaving both outputs as they were; -1 when len is not 509 or a cipher step
 * failed.
*/
int tm_circuit_unwrap_back (tm_circuit * circ, const uint8_t * body, size_t len,
                            int * from_hop, uint8_t * plain_out /*509*/);

/**
 * @brief Add the circuit's own forward layers to a body the caller already
 * sealed end-to-end.
 * No digest is stamped: the destination sits beyond the last hop - the onion
 * service on a joined rendezvous circuit - so only the keys of Alice's side of
 * the circuit apply, and the end-to-end stamp is the caller's
 * (docs/torspec/spec/rend-spec/rendezvous-protocol.md).
 * @param circ The circuit (in/out: the Kf stream of every hop, n down to 1,
 *             advances by 509 bytes; no digest chain moves).
 * @param body509 The cell body (in/out: at least 509 bytes, ciphered in place).
 * @return 0 on success, including a circuit with no hops, which changes
 * nothing; -1 on the first cipher failure - the layers already applied
 * advanced their streams and left the body half-ciphered.
*/
int tm_circuit_layer_forward (tm_circuit * circ, uint8_t * body509);

/**
 * @brief Variant of tm_circuit_unwrap_back that also returns the body when no
 * hop recognizes it.
 * A cell sealed end-to-end by a service on a joined circuit carries no hop's Db
 * stamp, so no layer here will claim it; its bytes must still reach the
 * end-to-end layer once every circuit stream has advanced
 * (docs/torspec/spec/rend-spec/rendezvous-protocol.md).
 * @param circ The circuit (in/out: as tm_circuit_unwrap_back - every attempted
 *             Kb stream advances, a Db chain only on a match).
 * @param body The cell body (in: len bytes).
 * @param len The body size (in; anything but 509 is refused before anything is
 *            touched).
 * @param from_hop The originating hop, 1-based (out: the accepted hop on the 1
 *                 return and 0 on the 0 return; set to 0 after a valid length
 *                 check, including a later cipher-failure -1; untouched when
 *                 len is not 509).
 * @param plain_out The body after peeling through the accepted hop on the 1
 *                  return, or after all circuit layers on the 0 return (out:
 *                  509 bytes; written on 1 and 0, untouched on -1).
 * @return 1 when the digest check accepts the cell (see the clone-failure
 * caveat above), from_hop set; 0 stripped but unrecognized, with from_hop 0
 * and the body in plain_out; -1 when len is not 509 or a cipher step failed.
 * @warning A return of 0 writes plain_out: a caller receiving 0 must not
 * treat the content as garbage or assume the previous buffer is still valid.
 * @see tm_circuit_unwrap_back().
*/
int tm_circuit_unwrap_back_ex (tm_circuit * circ, const uint8_t * body,
                               size_t len, int * from_hop, uint8_t * plain_out);

/**
 * @brief Create one relay-side circuit layer from a handshake keys blob.
 * @param keys The ntor keys blob (in: the 92-byte keys result of
 *             tm_ntor_server_handle/tm_ntor3_server_handle; copied only for the
 *             duration of the call).
 * @return The one-hop relay circuit, or NULL when the circuit or its hop state
 *         could not be allocated or initialized. The identity field is zeroed.
 * @note Used by the mock relay in the integration tests; a single hop
 * carries this circuit.
*/
tm_circuit * tm_circuit_new_relay_side (const uint8_t keys[TM_NTOR_KEYS_LEN]);

/**
 * @brief Peel this relay's forward layer off a received cell.
 * @param circ The circuit (inout: its forward stream advances on every
 *             valid-length call).
 * @param body The cell body (inout: 509 bytes, decrypted in place; a
 *             pass-through leaves the peeled layer in it).
 * @param len Its size (in; must be 509).
 * @param plain_out The plaintext when this layer accepts the cell (out: 509
 *                  bytes on the 1 return; otherwise untouched).
 * @param recognized Destination flag (out: cleared for a valid-length call,
 *                   then set to 1 when this layer accepts the cell; untouched
 *                   when len is not 509).
 * @return 1 when the layer accepts the cell, 0 for pass-through, -1 for an
 * invalid length or cipher failure.
*/
int tm_circuit_relay_recv_fwd (tm_circuit * circ, uint8_t * body, size_t len,
                               uint8_t * plain_out, int * recognized);

/**
 * @brief Apply the backward layer to a cell originated here or below.
 * @param circ The circuit (inout: its backward stream advances when the cipher
 *             step is attempted; originated cells also attempt to advance
 *             d_bwd_send before ciphering).
 * @param body The cell body (inout: 509 bytes, stamped and/or ciphered in
 *             place; earlier changes remain if a later step fails).
 * @param len Its size (in; must be 509).
 * @param originated Nonzero stamps the digest with the backward-send state
 *                   before ciphering (in); zero skips the stamp.
 * @return 0 on success; -1 for an invalid length, digest-stamp failure, or
 * cipher failure.
*/
int tm_circuit_relay_send_back (tm_circuit * circ, uint8_t * body, size_t len,
                                int originated);

#endif
