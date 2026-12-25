/**
 * @file
 * @brief Cell framing: reads and writes cell packets on link protocol
 * versions 3 and 4, with fixed-size and variable-size bodies. CircID
 * (circuit identifier) is 2 octets on version 3 and 4 octets on version 4.
 * Initial VERSIONS cells use link protocol version 0 (v0) framing with a
 * 2-octet CircID in the writer. The reader's VERSIONS branch reparses that
 * form after an initial header probe;
 * see sources/tormin/protocol/tor-spec/cell.h for the link4 restriction in
 * the current implementation. Each entry point's contract is documented at
 * its declaration in that file.
 * @par Spec
 * - docs/torspec/spec/tor-spec/cell-packet-format.md#cell-packet-format
 * - docs/torspec/spec/tor-spec/negotiating-channels.md#VERSIONS-cells
 */
#include <string.h>
#include <stdlib.h>
#include "cell.h"
#include "../common/proto.h"

void
tm_cell_init (tm_cell * cell)
{
    cell->circid = 0;
    cell->cmd    = 0;
    tm_buf_init(&cell->body);
}
void
tm_cell_free (tm_cell * cell)
{
    tm_buf_free(&cell->body);
}

int
tm_cell_read (tm_buf * stream, int link4, tm_cell * out)
{
    size_t avail  = stream->len - stream->off;
    int    cidlen = link4 ? 4 : 2;
    if (avail < (size_t) (cidlen + 1))
        return 0;
    const uint8_t * pos = stream->bytes + stream->off;
    uint32_t        cid = 0;
    for (int i = 0; i < cidlen; i++)
        cid = (cid << 8) | pos[i];
    uint8_t cmd = pos[cidlen];
    size_t  need;
    if (TM_IS_VARLEN(cmd) && cmd != TM_CMD_VERSIONS)
    {
        if (avail < (size_t) (cidlen + 1 + 2))
            return 0;
        size_t blen = ((size_t) pos[cidlen + 1] << 8) | pos[cidlen + 2];
        need        = cidlen + 1 + 2 + blen;
        if (avail < need)
            return 0;
        tm_cell_init(out);
        out->circid = cid;
        out->cmd    = cmd;
        tm_buf_put(&out->body, pos + cidlen + 3, blen);
    }
    else if (cmd == TM_CMD_VERSIONS)
    {
        /* Initial VERSIONS uses link protocol version 0 (v0) framing
           (2-octet CircID):
           docs/torspec/spec/tor-spec/cell-packet-format.md */
        if (avail < (size_t) (2 + 1 + 2))
            return 0; /* v0 framing: 2-octet CircID */
        size_t blen = ((size_t) pos[3] << 8) | pos[4];
        need        = 2 + 1 + 2 + blen;
        if (avail < need)
            return 0;
        tm_cell_init(out);
        out->circid = ((uint32_t) pos[0] << 8) | pos[1];
        out->cmd    = cmd;
        tm_buf_put(&out->body, pos + 5, blen);
    }
    else
    {
        need = (size_t) (1 + cidlen + TM_CELL_BODY_LEN);
        if (avail < need)
            return 0;
        tm_cell_init(out);
        out->circid = cid;
        out->cmd    = cmd;
        size_t blen = TM_CELL_BODY_LEN;
        /* do not stall on junk cells with an all-zero body: keep 509;
           decoders look at their own fields */
        tm_buf_put(&out->body, pos + cidlen + 1, blen);
    }
    tm_buf_consume(stream, need);
    return 1;
}

int
tm_cell_write (tm_buf * out, int link4, uint32_t circid, uint8_t cmd,
               const void * body, size_t blen)
{
    int cidlen = link4 ? 4 : 2;
    if (cmd == TM_CMD_VERSIONS)
        cidlen = 2; /* always v0 framing */
    uint8_t hdr[7];
    for (int i = 0; i < cidlen; i++)
        hdr[i] = (uint8_t) (circid >> (8 * (cidlen - 1 - i)));
    hdr[cidlen] = cmd;
    if (TM_IS_VARLEN(cmd))
    {
        if (blen > TOR_VAR_CELL_BODY_MAX)
            return -1;
        hdr[cidlen + 1] = (uint8_t) (blen >> 8);
        hdr[cidlen + 2] = (uint8_t) blen;
        if (tm_buf_put(out, hdr, cidlen + 3))
            return -1;
        if (blen && tm_buf_put(out, body, blen))
            return -1;
    }
    else
    {
        if (blen > TM_CELL_BODY_LEN)
            return -1;
        if (tm_buf_put(out, hdr, cidlen + 1))
            return -1;
        if (blen && tm_buf_put(out, body, blen))
            return -1;
        if (blen < TM_CELL_BODY_LEN)
        {
            static const uint8_t zeros[TM_CELL_BODY_LEN] = {0};
            if (tm_buf_put(out, zeros, TM_CELL_BODY_LEN - blen))
                return -1;
        }
    }
    return 0;
}
