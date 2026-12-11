/* tormin — cell wire format (docs/torspec/spec/tor-spec/cell-packet-format.md)
 */
#ifndef TORMIN_CELL_H
#define TORMIN_CELL_H
#include <stdint.h>
#include <stddef.h>
#include "../common/util.h"

#define TM_CELL_BODY_LEN 509
#define TM_CMD_PADDING 0
#define TM_CMD_CREATE 1
#define TM_CMD_CREATED 2
#define TM_CMD_RELAY 3
#define TM_CMD_DESTROY 4
#define TM_CMD_CREATE_FAST 5
#define TM_CMD_CREATED_FAST 6
#define TM_CMD_VERSIONS 7
#define TM_CMD_NETINFO 8
#define TM_CMD_RELAY_EARLY 9
#define TM_CMD_CREATE2 10
#define TM_CMD_CREATED2 11
#define TM_CMD_PADDING_NEGOTIATE 12
#define TM_CMD_VPADDING 128
#define TM_CMD_CERTS 129
#define TM_CMD_AUTH_CHALLENGE 130
#define TM_CMD_AUTHENTICATE 131

#define TM_IS_VARLEN(cmd) ((cmd) >= 128 || (cmd) == TM_CMD_VERSIONS)

typedef struct
{
    uint32_t circid;
    uint8_t  cmd;
    tm_buf   body; /* no body padding; always one extra NUL terminator */
} tm_cell;

/* prepare an empty cell: cell (out: zeroed, owns no memory yet). */
void tm_cell_init (tm_cell * cell);
/* release the body buffer: cell (inout: body freed, do not reuse). */
void tm_cell_free (tm_cell * cell);

/* Read one cell from the accumulated stream: stream (inout: bytes
 * consumed when 1 returned), link4 (in: 4-byte CIRCID form, link protocol
 * >= 4), out (out: filled when 1). Returns 1=consumed, 0=need more. */
int tm_cell_read (tm_buf * stream, int link4, tm_cell * out);

/* Serialize a cell to the stream (fixed cells padded with zeros): out
 * (inout: header+body appended), link4 (in), circid (in), cmd (in),
 * body (in: blen bytes), blen (in: byte count). 0 ok, -1 too long. */
int tm_cell_write (tm_buf * out, int link4, uint32_t circid, uint8_t cmd,
                   const void * body, size_t blen);

#endif
