/**
 * @file
 * @brief tormin - the cell wire format: command codes, the tm_cell type and the
 * framing entry points.
 * Cells are fixed-size with a 509-byte body, except the commands TM_IS_VARLEN
 * accepts, which carry a 2-byte big-endian Length instead. Initial VERSIONS
 * cells use link protocol version 0 (v0) framing with a 2-octet CircID
 * (circuit identifier) in the writer and in the reader's special VERSIONS
 * branch.
 * @par Spec
 * - docs/torspec/spec/tor-spec/cell-packet-format.md#cell-packet-format
 * - docs/torspec/spec/tor-spec/negotiating-channels.md#VERSIONS-cells
 */
#ifndef TORMIN_CELL_H
#define TORMIN_CELL_H
#include <stdint.h>
#include <stddef.h>
#include "../common/util.h"

/**
 * @brief Body size of a fixed-length cell in bytes (CELL_BODY_LEN = 509).
 */
#define TM_CELL_BODY_LEN 509
/**
 * @brief Command 0 (PADDING): link padding; a fixed-length cell.
 */
#define TM_CMD_PADDING 0
/**
 * @brief Command 1 (CREATE): create a circuit (deprecated); a fixed-length
 * cell.
 */
#define TM_CMD_CREATE 1
/**
 * @brief Command 2 (CREATED): acknowledge a CREATE (deprecated); a
 * fixed-length cell.
 */
#define TM_CMD_CREATED 2
/**
 * @brief Command 3 (RELAY): end-to-end relay data; a fixed-length cell.
 */
#define TM_CMD_RELAY 3
/**
 * @brief Command 4 (DESTROY): destroy a circuit; a fixed-length cell.
 */
#define TM_CMD_DESTROY 4
/**
 * @brief Command 5 (CREATE_FAST): create a one-hop circuit without
 * public-key operations; a fixed-length cell.
 */
#define TM_CMD_CREATE_FAST 5
/**
 * @brief Command 6 (CREATED_FAST): acknowledge a CREATE_FAST; a
 * fixed-length cell.
 */
#define TM_CMD_CREATED_FAST 6
/**
 * @brief Command 7 (VERSIONS): negotiate the link protocol; a
 * variable-length cell. The initial exchange uses link protocol version 0
 * (v0).
 */
#define TM_CMD_VERSIONS 7
/**
 * @brief Command 8 (NETINFO): time and address information; a fixed-length
 * cell.
 */
#define TM_CMD_NETINFO 8
/**
 * @brief Command 9 (RELAY_EARLY): end-to-end data during circuit build,
 * limited; a fixed-length cell.
 */
#define TM_CMD_RELAY_EARLY 9
/**
 * @brief Command 10 (CREATE2): create a circuit; a fixed-length cell.
 */
#define TM_CMD_CREATE2 10
/**
 * @brief Command 11 (CREATED2): acknowledge a CREATE2; a fixed-length cell.
 */
#define TM_CMD_CREATED2 11
/**
 * @brief Command 12 (PADDING_NEGOTIATE): negotiate link padding; a
 * fixed-length cell.
 */
#define TM_CMD_PADDING_NEGOTIATE 12
/**
 * @brief Command 128 (VPADDING): variable-length link padding.
 */
#define TM_CMD_VPADDING 128
/**
 * @brief Command 129 (CERTS): certificates; a variable-length cell.
 */
#define TM_CMD_CERTS 129
/**
 * @brief Command 130 (AUTH_CHALLENGE): challenge value; a variable-length
 * cell.
 */
#define TM_CMD_AUTH_CHALLENGE 130
/**
 * @brief Command 131 (AUTHENTICATE): authenticate the initiator; a
 * variable-length cell.
 */
#define TM_CMD_AUTHENTICATE 131

/**
 * @brief Test whether a command uses variable-length framing.
 * @param cmd Command value to test (in; it may be evaluated up to twice).
 * @return Nonzero for command values >= 128 and for TM_CMD_VERSIONS (7), 0
 * otherwise.
 */
#define TM_IS_VARLEN(cmd) ((cmd) >= 128 || (cmd) == TM_CMD_VERSIONS)

/**
 * @brief One cell in flight: the CircID, the command octet and the body
 * buffer the cell owns.
 */
typedef struct
{
    /**
     * @brief CircID in host order; on the wire 2 octets big-endian on link
     * protocol version 3 and 4 octets on version 4. The current VERSIONS
     * path always uses 2 octets; 0 means no circuit.
     */
    uint32_t circid;
    /**
     * @brief The cell command: a TM_CMD_* octet; it decides the framing
     * (TM_IS_VARLEN) and what the body holds.
     */
    uint8_t cmd;
    /**
     * @brief Owned body buffer.
     * Fixed cells read all 509 wire bytes, including padding; variable cells
     * read exactly Length bytes. tm_cell_write() pads fixed outgoing bodies
     * with zeros. tm_buf keeps one NUL terminator byte after the content.
     */
    tm_buf body;
} tm_cell;

/**
 * @brief Prepare an empty cell.
 * @param cell The cell to prepare (out; circid and cmd are set to 0 and body
 * is initialized empty). The cell must not already own a body buffer; this
 * function does not free an existing allocation.
 */
void tm_cell_init (tm_cell * cell);

/**
 * @brief Release the body buffer.
 * @param cell The cell to release (in/out; body is freed and reset to empty;
 * circid and cmd are unchanged). NULL is not accepted.
 * @see tm_cell_init()
 */
void tm_cell_free (tm_cell * cell);

/**
 * @brief Read one complete cell from the accumulated stream.
 * A fixed cell needs its CircID (circuit identifier; 2 or 4 octets), one
 * command octet, and a 509-octet body; a variable cell needs its header plus
 * the body announced by its 2-byte big-endian Length. In the initial
 * negotiation path, the VERSIONS branch uses link protocol version 0 (v0)
 * framing with a 2-octet CircID.
 * @param stream Accumulated wire bytes (in/out; the cell's bytes are consumed
 * when 1 is returned, and nothing moves when 0).
 * @param link4 Nonzero when the negotiated link protocol is >= 4 (in; selects
 * the 4-octet CircID form for the initial header probe).
 * @param out Destination cell (out). Initialized only when a complete cell
 * is available and untouched when 0 is returned. A returned body is owned by
 * out and must be released with tm_cell_free(); any previously owned body
 * buffer is not freed.
 * @see tm_cell_free()
 * @return 1 when a whole cell was consumed, 0 when more bytes are needed;
 * never blocks and has no framing-error return. Body-buffer allocation
 * failures from tm_buf_put() are not checked, so 1 does not guarantee that
 * the body was allocated.
 * @note The VERSIONS branch, when reached, reparses the header with 2-octet
 * CircID framing after the initial probe. With link4 nonzero that probe
 * can read a different command octet and prevent the branch from being
 * reached; use link4 == 0 for VERSIONS input in the current implementation.
 */
int tm_cell_read (tm_buf * stream, int link4, tm_cell * out);

/**
 * @brief Serialize a cell and append it to the stream; fixed cells are padded
 * with zeros to the 509-byte body.
 * Variable cells carry a 2-byte big-endian Length instead of padding; the
 * current writer emits every VERSIONS cell with link protocol version 0 (v0)
 * framing (2-octet CircID), whatever link4 says. This matches the initial
 * negotiation exchange.
 * @param out The stream to append the cell to (in/out; header and body
 *            appended).
 * @param link4 Nonzero when the negotiated link protocol is >= 4 (in; selects
 *              the 4-octet CircID form; overridden for VERSIONS).
 * @param circid The CircID (in; emitted big-endian, with only the low 16 bits
 * emitted when the 2-octet CircID form is used).
 * @param cmd The command octet (in; a TM_CMD_* value; selects the framing via
 *            TM_IS_VARLEN).
 * @param body The body bytes (in; blen of them; may be NULL only when blen is
 * 0, otherwise it must point to blen readable bytes).
 * @param blen Body size (in; bytes; at most 509 for a fixed cell, at most 65535
 *             for a variable one).
 * @return 0 when the whole cell was appended; -1 when blen exceeds the limit
 * or an append allocation failed - on failure the stream may already hold
 * part of the cell. VERSIONS calls use the 2-octet CircID form.
 */
int tm_cell_write (tm_buf * out, int link4, uint32_t circid, uint8_t cmd,
                   const void * body, size_t blen);

#endif
