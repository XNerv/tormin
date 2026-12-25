/**
 * @file
 * @brief Encode and decode the enveloped relay-message body.
 *
 * tm_relay_encode() appends Command(1), Recognized(2), StreamID(2), Digest(4),
 * Length(2), Data, and Padding to a 509-octet relay-cell body.
 * tm_relay_decode() extracts Command, Recognized, StreamID, and Length from a
 * decrypted body;
 * Digest is neither validated nor returned. The envelope is 11 octets;
 * tm_relay_decode() rejects lengths shorter than that, and Length starts at
 * zero-based offset 9.
 * The returned Data pointer refers to body storage and remains valid only while
 * that storage is alive.
 *
 * Normative home (read-only torspec clone; module map: docs/spec-map.md):
 * docs/torspec/spec/tor-spec/relay-cells.md#relay-cells.
 *
 * tm_relay_encode() writes Recognized and Digest as zero. The circuit layer
 * stamps Digest before onion encryption; Recognized is not stamped separately.
 * Padding contains up to four zero octets followed by random octets (all zero
 * when fewer than four padding octets remain). The Digest rules are in
 * docs/torspec/spec/tor-spec/relay-cells.md#digest-field and the padding rules
 * are in docs/torspec/spec/tor-spec/relay-cells.md#relay-cell-padding. When at
 * least the envelope is present, tm_relay_decode() clamps an oversized Length
 * to the available bytes after the envelope; it does not validate Digest or
 * Recognized.
 */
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
    tm_buf_put_be(out, 0, 4); /* digest: circuit-stamped before encryption */
    tm_buf_put_be(out, dl, 2);
    if (dl)
        tm_buf_put(out, data, dl);
    size_t pad = TM_RELAY_BODY_LEN - TM_RELAY_HEADER_LEN - dl;
    if (pad)
    {
        /* up to four zero bytes, then random fill (all zero if shorter):
         * docs/torspec/spec/tor-spec/relay-cells.md#relay-cell-padding
         */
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
    /* docs/torspec/spec/tor-spec/relay-cells.md#relay-cells envelope:
     * Command(1)|Recognized(2)|StreamID(2)|Digest(4)|Length(2)
     */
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
