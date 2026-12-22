/**
 * @file
 * @brief tormin - the cell wire format: command codes, the tm_cell type and the
 * framing entry points.
 * Cells are fixed-size with a 509-byte body, except the commands TM_IS_VARLEN
 * accepts, which carry a 2-byte big-endian Length instead; VERSIONS cells
 * always use link-v0 (2-byte CircuitID) framing.
 * @par Spec
 * - docs/torspec/spec/tor-spec/cell-packet-format.md */
#ifndef TORMIN_CELL_H
#define TORMIN_CELL_H
#include <stdint.h>
#include <stddef.h>
#include "../common/util.h"

/** @brief Body size of a fixed-length cell in bytes (CELL_BODY_LEN = 509). */
#define TM_CELL_BODY_LEN 509
/** @brief Command 0 (PADDING): link padding; a fixed-length cell. */
#define TM_CMD_PADDING 0
/** @brief Command 1 (CREATE): create a circuit; a fixed-length cell. */
#define TM_CMD_CREATE 1
/** @brief Command 2 (CREATED): acknowledge a CREATE; a fixed-length cell. */
#define TM_CMD_CREATED 2
/** @brief Command 3 (RELAY): end-to-end relay data; a fixed-length cell. */
#define TM_CMD_RELAY 3
/** @brief Command 4 (DESTROY): destroy a circuit; a fixed-length cell. */
#define TM_CMD_DESTROY 4
/** @brief Command 5 (CREATE_FAST): create a circuit without public keys; a
 * fixed-length cell. */
#define TM_CMD_CREATE_FAST 5
/** @brief Command 6 (CREATED_FAST): acknowledge a CREATE_FAST; a
 * fixed-length cell. */
#define TM_CMD_CREATED_FAST 6
/** @brief Command 7 (VERSIONS): negotiate the link protocol; a
 * variable-length cell always framed with link v = 0. */
#define TM_CMD_VERSIONS 7
/** @brief Command 8 (NETINFO): time and address information; a fixed-length
 * cell. */
#define TM_CMD_NETINFO 8
/** @brief Command 9 (RELAY_EARLY): end-to-end data during circuit build,
 * limited; a fixed-length cell. */
#define TM_CMD_RELAY_EARLY 9
/** @brief Command 10 (CREATE2): create a circuit; a fixed-length cell. */
#define TM_CMD_CREATE2 10
/** @brief Command 11 (CREATED2): acknowledge a CREATE2; a fixed-length cell. */
#define TM_CMD_CREATED2 11
/** @brief Command 12 (PADDING_NEGOTIATE): negotiate link padding; a
 * fixed-length cell. */
#define TM_CMD_PADDING_NEGOTIATE 12
/** @brief Command 128 (VPADDING): variable-length link padding. */
#define TM_CMD_VPADDING 128
/** @brief Command 129 (CERTS): certificates; a variable-length cell. */
#define TM_CMD_CERTS 129
/** @brief Command 130 (AUTH_CHALLENGE): challenge value; a variable-length
 * cell. */
#define TM_CMD_AUTH_CHALLENGE 130
/** @brief Command 131 (AUTHENTICATE): authenticate the initiator; a
 * variable-length cell. */
#define TM_CMD_AUTHENTICATE 131

/** @brief Decide whether a command denotes a variable-length cell: true for
 * commands >= 128 and for VERSIONS (7), false for every other command. */
#define TM_IS_VARLEN(cmd) ((cmd) >= 128 || (cmd) == TM_CMD_VERSIONS)

/** @brief One cell in flight: the circuit id, the command octet and the body
 * buffer the cell owns. */
typedef struct
{
    /** @brief Circuit id in host order; on the wire 2 octets big-endian on
     * link v3 and 4 on link v4, and 0 means no circuit. */
    uint32_t circid;
    /** @brief The cell command: a TM_CMD_* octet; it decides the framing
     * (TM_IS_VARLEN) and what the body holds. */
    uint8_t cmd;
    /** @brief Body buffer the cell owns: fixed cells keep all 509 wire bytes
     * (padding not stripped), variable cells exactly Length bytes; this
     * module never pads it, and one NUL terminator byte follows the content. */
    tm_buf body; /* no body padding; always one extra NUL terminator */
} tm_cell;

/** @brief Prepare an empty cell.
 * @param cell The cell to prepare (out; zeroed, owns no memory yet). */
void tm_cell_init (tm_cell * cell);

/** @brief Release the body buffer.
 * @param cell The cell to release (in/out; body freed, do not reuse). */
void tm_cell_free (tm_cell * cell);

/** @brief Read one cell from the accumulated stream.
 * A fixed cell needs 1 + CIRCID_LEN + 509 bytes; a variable cell needs its
 * header plus the body its 2-byte big-endian Length announces; a VERSIONS cell
 * is parsed with link-v0 (2-byte CircuitID) framing whatever link4 says.
 * @param stream Accumulated wire bytes (in/out; the cell's bytes are consumed
 *               when 1 is returned, nothing moves when 0).
 * @param link4 Nonzero when the negotiated link protocol is >= 4 (in; selects
 *              the 4-byte CircuitID form).
 * @param out Destination cell (out; reset before the fill when 1 is returned -
 *            any previously owned body buffer is not freed).
 * @return 1 when a whole cell was consumed, 0 when the stream does not hold
 * one yet; never blocks. */
int tm_cell_read (tm_buf * stream, int link4, tm_cell * out);

/** @brief Serialize a cell and append it to the stream; fixed cells are padded
 * with zeros to the 509-byte body.
 * Variable cells carry a 2-byte big-endian Length instead of padding; a
 * VERSIONS cell is always emitted with link-v0 (2-byte CircuitID) framing
 * whatever link4 says.
 * @param out The stream to append the cell to (in/out; header and body
 *            appended).
 * @param link4 Nonzero when the negotiated link protocol is >= 4 (in; selects
 *              the 4-byte CircuitID form; overridden for VERSIONS).
 * @param circid The circuit id (in; emitted big-endian).
 * @param cmd The command octet (in; a TM_CMD_* value; selects the framing via
 *            TM_IS_VARLEN).
 * @param body The body bytes (in; blen of them; may be NULL when blen is 0).
 * @param blen Body size (in; bytes; at most 509 for a fixed cell, at most 65535
 *             for a variable one).
 * @return 0 when the whole cell was appended; -1 when blen exceeds the limit
 * or an allocation failed - on failure the stream may already hold part of
 * the cell. */
int tm_cell_write (tm_buf * out, int link4, uint32_t circid, uint8_t cmd,
                   const void * body, size_t blen);

#endif
