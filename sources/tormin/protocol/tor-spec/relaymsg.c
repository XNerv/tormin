/**
 * @file
 * @brief tormin - the enveloped relay message: encode and decode of the
 * 11-octet header, the digest field and the padding of a 509-byte body.
 *
 * Both directions of the envelope live here. tm_relay_encode() appends
 * Command(1) Recognized(2) StreamID(2) Digest(4) Length(2), the payload and the
 * padding that fills the rest of the body; tm_relay_decode() reads those five
 * fields back. The header is 11 octets, so a shorter body is refused and the
 * Length octets sit at offset 9.
 *
 * Normative home (read-only torspec clone; module map: docs/spec-map.md):
 * docs/torspec/spec/tor-spec/relay-cells.md.
 *
 * Before reading a prototype: Recognized and Digest are written as zero here
 * and belong to the onion layer, which stamps them on the way out; the
 * padding is four zero octets then random bytes; and a Length larger than
 * the bytes present is clamped to them, never rejected. */
#include <string.h>
#include "relaymsg.h"
#include "cell.h"
#include "../common/proto.h"
#include "crypto.h"

int
tm_relay_encode (tm_buf * out, uint8_t cmd, uint16_t streamid,
                 const void * data, size_t dl)
{
    if (dl > TM_RELAY_BODY_LEN - TM_RELAY_HEADER_LEN)
        return -1;
    size_t start = out->len;
    (void) start;
    tm_buf_putc(out, cmd);
    tm_buf_put_be(out, 0, 2); /* recognized */
    tm_buf_put_be(out, streamid, 2);
    /* digest rule: docs/torspec/spec/tor-spec/relay-cells.md#digest-field */
    tm_buf_put_be(out, 0, 4); /* digest: stamped later by the onion layer */
    tm_buf_put_be(out, dl, 2);
    if (dl)
        tm_buf_put(out, data, dl);
    size_t pad = TM_RELAY_BODY_LEN - TM_RELAY_HEADER_LEN - dl;
    if (pad)
    {
        /* four zero bytes then random fill:
           docs/torspec/spec/tor-spec/relay-cells.md#relay-cell-padding */
        size_t chunk = pad < 4 ? pad : 4;
        tm_buf_put(out, "\0\0\0\0", chunk);
        if (pad > chunk)
        {
            uint8_t fill[TM_RELAY_BODY_LEN];
            tm_rand(fill, pad - chunk);
            tm_buf_put(out, fill, pad - chunk);
        }
    }
    return 0;
}

int
tm_relay_decode (const uint8_t * body, size_t len, uint8_t * cmd,
                 uint16_t * streamid, const uint8_t ** data, size_t * dl,
                 int * recognized)
{
    if (len < TM_RELAY_HEADER_LEN)
        return -1;
    /* docs/torspec/spec/tor-spec/relay-cells.md envelope:
     * Command(1)|Recognized(2)|StreamID(2)|Digest(4)|Length(2) */
    *cmd        = body[TOR_RELAY_CMD_OFF];
    *recognized = (body[TOR_RELAY_REC_OFF] | body[TOR_RELAY_REC_OFF + 1]) != 0;
    *streamid   = (uint16_t) ((body[TOR_RELAY_SID_OFF] << 8) |
                            body[TOR_RELAY_SID_OFF + 1]);
    size_t dlen =
        (size_t) ((body[TOR_RELAY_LEN_OFF] << 8) | body[TOR_RELAY_LEN_OFF + 1]);
    if (dlen > len - TM_RELAY_HEADER_LEN)
        dlen = len - TM_RELAY_HEADER_LEN;
    *data = body + TM_RELAY_HEADER_LEN;
    *dl   = dlen;
    return 0;
}
