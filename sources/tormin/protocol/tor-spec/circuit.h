/** @file\
 * @brief Onion-layer circuits: the client side and a mock relay side.\
 * Every relay cell moved through these calls is a TM_RELAY_BODY_LEN (509) byte
 * body; a function that receives one says so, and refuses any other length
 * where it checks the count.\
 * Hops are numbered from 1: hop 1 is the first appended, hop n the last, and 0
 * is never a valid hop index.\
 * Each hop carries two rolling AES-128-CTR streams, Kf forward and Kb backward,
 * and four SHA-1 chains: d_send (Df, client to hop), d_recv (Db, hop to
 * client), d_recv_fwd (Df again, a relay reading forward cells in) and
 * d_bwd_send (Db again, a relay stamping its own replies). The counter moves on
 * by 509 bytes for every cell crossing the hop and is never reset per cell
 * (docs/torspec/spec/tor-spec/preliminaries.md:61, ADR-007); a chain advances
 * only for a cell that starts or ends at that hop, so an unrecognized forwarded
 * cell leaves it untouched (docs/torspec/spec/tor-spec/relay-cells.md:135).\
 * Ownership: no function here keeps a pointer a caller passed in. The hop
 * copies the key bytes and the identity digest it needs and reads the rest only
 * for the duration of the call; buffers stay the caller's.\
 * @par Spec\
 * - docs/torspec/spec/tor-spec/routing-relay-cells.md: which keys each layer
 *   uses, in which order, in both directions.\
 * - docs/torspec/spec/tor-spec/setting-circuit-keys.md: where Df, Db, Kf and
 *   Kb come from. */
#ifndef TORMIN_CIRCUIT_H
#define TORMIN_CIRCUIT_H
#include <stdint.h>
#include "../common/util.h"
#include "relaymsg.h"
#include "ntor.h" /* TM_NTOR_KEYS_LEN for keys[] params */

/** @brief Upper bound on the hop layers a single circuit can hold. */
#define TM_MAX_HOPS 8

/** @brief One circuit's onion layers; the client side stacks N of them.\
 * The layout is private to circuit.c: a client/relay flag, an array of
 * TM_MAX_HOPS hop states, the number of hops in use and a downstream link. A
 * client circuit starts with 0 layers and grows one at a time with
 * tm_circuit_append_hop(); a relay-side instance is built with exactly 1,
 * its own layer against the client. */
typedef struct tm_circuit tm_circuit;

/** @brief Create a client-side circuit with no hops yet.\
 * The structure is allocated zeroed and flagged as the client side: no
 * handshake, no hop state, nothing on the wire. The hop count starts at 0.\
 * @return The circuit, or NULL when the allocation fails. */
tm_circuit * tm_circuit_new_client (void);

/** @brief Release a circuit: every hop's cipher streams and digest chains, then
 * the circuit itself.\
 * Only the hops in use are visited, so a hop whose derivation failed is not
 * touched here.\
 * @param circ The circuit (in/out: freed; NULL is ignored). */
void tm_circuit_free (tm_circuit * circ);

/** @brief Append one hop layer to a client circuit, derived from a finished
 * handshake.\
 * The blob fills the new hop's two ciphers and seeds its four digest chains; Df
 * seeds d_send and d_recv_fwd, Db seeds d_recv and d_bwd_send. The hop count
 * grows only after the derivation succeeded.\
 * @param circ The circuit (in/out: the new hop is appended at index n).\
 * @param keys The handshake key blob Df(20)|Db(20)|Kf(16)|Kb(16)|nonce(20) (in:
 *             92 bytes, read only for the call).\
 * @param id20 The hop's identity digest (in: 20 bytes; may be NULL, which
 *             leaves the field zeroed).\
 * @return 0 when the hop was added; -1 when the circuit already holds
 * TM_MAX_HOPS hops, or -1 when a cipher stream or digest state could not be
 * allocated (then the hop is not counted). */
int tm_circuit_append_hop (tm_circuit *  circ,
                           const uint8_t keys[TM_NTOR_KEYS_LEN],
                           const uint8_t id20[20]);

/** @brief How many hop layers the circuit carries right now.\
 * @param circ The circuit (in).\
 * @return The hop count: 0 on a fresh client circuit, 1 on a relay-side one,
 * never more than TM_MAX_HOPS. */
int tm_circuit_nops (const tm_circuit * circ);

/** @brief Read the current 20-byte running digest of one hop's chain, for an
 * authenticated RELAY_SENDME.\
 * The value is the rolling digest of the cells that started or ended at that
 * hop (docs/torspec/spec/tor-spec/flow-control.md#sendme-message-format).
 * Reading it does not advance any chain: the backend returns the current digest
 * from a clone, so a probe is free of side effects.\
 * @param circ The circuit (in; its digest chains stay untouched).\
 * @param hop Which hop, 1-based (in).\
 * @param dir Chain selector (in): 0 d_send (Df, client to hop), 1 d_recv (Db,
 *            hop to client), 2 d_recv_fwd (relay side, forward cells in),
 *            anything else d_bwd_send (relay side, cells out to the client).\
 * @param out The digest (out: 20 bytes).\
 * @return 0 on success; -1 when hop falls outside 1..tm_circuit_nops(), or when
 * the backend digest fails.\
 * @note dir não é validado: qualquer valor fora de 0, 1 e 2 cai na cadeia
 * d_bwd_send, inclusive valores negativos. Passe sempre um seletor
 * explícito. */
int tm_circuit_digest_at (const tm_circuit * circ, int hop, int dir,
                          uint8_t out[20]);

/** @brief Seal a relay cell end-to-end: build the envelope, stamp it with the
 * destination hop's forward digest, then apply the forward layers.\
 * @par Pipeline\
 * 1. Envelope - the 509-byte body is appended with the recognized field and the
 * digest zeroed (docs/torspec/spec/tor-spec/relay-cells.md:198).\
 * 2. Stamp - the digest field is filled from Df_dest, which advances by the
 * whole body (docs/torspec/spec/tor-spec/relay-cells.md:128).\
 * 3. Layers - the body is ciphered with Kf_dest down to Kf_1, the order the
 * spec gives for a cell leaving the client
 * (docs/torspec/spec/tor-spec/routing-relay-cells.md:35).\
 * @param circ The circuit (in/out: the Kf stream of every hop 1..dest_hop and
 *             the Df chain of dest_hop advance; nothing else moves).\
 * @param dest_hop The hop the cell is sealed for, 1-based (in).\
 * @param cmd The relay command byte (in) - choosing RELAY_EARLY over RELAY
 *            stays with the caller.\
 * @param streamid The stream id (in: 0 for a circuit-wide command).\
 * @param data The payload (in: dl bytes).\
 * @param dl The payload size (in: at most 498 bytes, the body minus the 11-byte
 *           header).\
 * @param body_out The destination buffer (in/out: the body is appended at its
 *                 current length; a payload that does not fit leaves it
 *                 untouched).\
 * @return 0 on success; -1 when dest_hop falls outside 1..tm_circuit_nops(),
 * when the payload overflows the body, or when a stamp or cipher step fails. */
int tm_circuit_wrap (tm_circuit * circ, int dest_hop /*1-based*/, uint8_t cmd,
                     uint16_t streamid, const void * data, size_t dl,
                     tm_buf * body_out);

/** @brief Peel a received backward cell hop by hop until a hop's Db digest
 * claims it.\
 * @par Pipeline\
 * 1. For I = 1..n, decrypt the body with Kb_I, the order the spec sets for a
 * cell arriving at the origin
 * (docs/torspec/spec/tor-spec/routing-relay-cells.md:90).\
 * 2. Only a layer whose recognized field reads zero is tested against the
 * digest at all - the field is a cheap filter on cells that are still encrypted
 * (docs/torspec/spec/tor-spec/relay-cells.md:122).\
 * 3. The first hop whose digest matches is the sender, and peeling stops
 * there.\
 * @param circ The circuit (in/out: the Kb stream of every layer peeled
 *             advances; a Db chain advances only when its digest matched).\
 * @param body The cell body (in: len bytes).\
 * @param len The body size (in; anything but 509 is refused before anything is
 *            touched).\
 * @param from_hop The originating hop, 1-based (out: written only on the 1
 *                 return).\
 * @param plain_out The fully peeled body (out: 509 bytes; written only on the 1
 *                  return).\
 * @return 1 when a hop's digest claimed the cell, with from_hop and
 * plain_out set; 0 when no hop recognized it, leaving both outputs as they
 * were; -1 when len is not 509 or a cipher step failed. */
int tm_circuit_unwrap_back (tm_circuit * circ, const uint8_t * body, size_t len,
                            int * from_hop, uint8_t * plain_out /*509*/);

/** @brief Add the circuit's own forward layers to a body the caller already
 * sealed end-to-end.\
 * No digest is stamped: the destination sits beyond the last hop - the onion
 * service on a joined rendezvous circuit - so only the keys of Alice's side of
 * the circuit apply, and the end-to-end stamp is the caller's
 * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:111).\
 * @param circ The circuit (in/out: the Kf stream of every hop, n down to 1,
 *             advances by 509 bytes; no digest chain moves).\
 * @param body509 The cell body (in/out: 509 bytes, ciphered in place).\
 * @return 0 on success, including a circuit with no hops, which changes
 * nothing; -1 on the first cipher failure - the layers already applied
 * advanced their streams and left the body half-ciphered. */
int tm_circuit_layer_forward (tm_circuit * circ, uint8_t * body509);

/** @brief tm_circuit_unwrap_back that always delivers the stripped body,
 * recognized or not.
 * A cell sealed end-to-end by a service on a joined circuit carries no hop's Db
 * stamp, so no layer here will claim it; its bytes must still reach the
 * end-to-end layer once every circuit stream has advanced
 * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:114-116).
 * @param circ The circuit (in/out: as tm_circuit_unwrap_back - every Kb stream
 *             peeled advances, a Db chain only on a match).
 * @param body The cell body (in: len bytes).
 * @param len The body size (in; anything but 509 is refused before anything is
 *            touched).
 * @param from_hop The originating hop, 1-based (out: the matching hop on the 1
 *                 return, 0 on the 0 return, and 0 on a cipher-failure -1 once
 *                 the loop has started; untouched only when len is not 509).
 * @param plain_out The fully stripped body (out: 509 bytes; written on the 1
 *                  and on the 0 return, untouched on -1).
 * @return 1 recognized, from_hop set; 0 stripped but unrecognized, with
 * from_hop 0 and the body in plain_out; -1 when len is not 509 or a cipher step
 * failed.
 * @warning No retorno 0 escreve em plain_out: quem receber 0 nao pode tratar o
 * conteudo como lixo, nem assumir que o buffer anterior ainda vale.
 * @see tm_circuit_unwrap_back(). */
int tm_circuit_unwrap_back_ex (tm_circuit * circ, const uint8_t * body,
                               size_t len, int * from_hop, uint8_t * plain_out);

/** @brief Create one relay-side circuit layer from a handshake keys blob.
 * @param keys The ntor keys blob (in: the keys[92] of ntor_server_handle).
 * @return The circuit, or NULL if it could not be allocated.
 * @note Used by the mock relay in the integration tests; a single hop
 * carries this circuit. */
tm_circuit * tm_circuit_new_relay_side (const uint8_t keys[TM_NTOR_KEYS_LEN]);

/** @brief Peel this relay's forward layer off a received cell.
 * @param circ The circuit (inout: its forward stream advances).
 * @param body The cell body (inout: 509 bytes; a pass-through leaves the peeled
 *             layer in it).
 * @param len Its size (in; must be 509).
 * @param plain_out The plaintext when this layer recognises the cell (out).
 * @param recognized 1 when this layer is the destination (out).
 * @return 1 recognised, 0 pass-through, -1 on error. */
int tm_circuit_relay_recv_fwd (tm_circuit * circ, uint8_t * body, size_t len,
                               uint8_t * plain_out, int * recognized);

/** @brief Apply the backward layer to a cell originated here or below.
 * @param circ The circuit (inout: its backward stream advances).
 * @param body The cell body (inout: 509 bytes, ciphered in place).
 * @param len Its size (in; must be 509).
 * @param originated 1 stamps the digest with the backward-send state before
 *                   ciphering (in).
 * @return 0 on success; -1 on failure. */
int tm_circuit_relay_send_back (tm_circuit * circ, uint8_t * body, size_t len,
                                int originated);

#endif
