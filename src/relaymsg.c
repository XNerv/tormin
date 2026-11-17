#include <string.h>
#include "tormin/relaymsg.h"
#include "tormin/cell.h"
#include "tormin/crypto.h"

int tm_relay_encode(tm_buf *out, uint8_t cmd, uint16_t streamid,
                    const void *data, size_t dl) {
    if (dl > TM_RELAY_BODY_LEN - TM_RELAY_HEADER_LEN) return -1;
    size_t start = out->len;
    (void)start;
    tm_buf_putc(out, cmd);
    tm_buf_put_be(out, 0, 2);                 /* recognized */
    tm_buf_put_be(out, streamid, 2);
    tm_buf_put_be(out, 0, 4);                 /* digest: preenchido pela camada */
    tm_buf_put_be(out, dl, 2);
    if (dl) tm_buf_put(out, data, dl);
    size_t pad = TM_RELAY_BODY_LEN - TM_RELAY_HEADER_LEN - dl;
    if (pad) {
        /* spec: 4 bytes zero + o restante aleatório */
        size_t z = pad < 4 ? pad : 4;
        tm_buf_put(out, "\0\0\0\0", z);
        if (pad > z) {
            uint8_t r[TM_RELAY_BODY_LEN];
            tm_rand(r, pad - z);
            tm_buf_put(out, r, pad - z);
        }
    }
    return 0;
}

int tm_relay_decode(const uint8_t *body, size_t len,
                    uint8_t *cmd, uint16_t *streamid,
                    const uint8_t **data, size_t *dl, int *recognized) {
    if (len < TM_RELAY_HEADER_LEN) return -1;
    *cmd = body[0];
    *recognized = (body[1] | body[2]) != 0;
    *streamid = (uint16_t)((body[3] << 8) | body[4]);
    size_t l = (size_t)((body[9] << 8) | body[10]);
    if (l > len - TM_RELAY_HEADER_LEN) l = len - TM_RELAY_HEADER_LEN;
    *data = body + TM_RELAY_HEADER_LEN;
    *dl = l;
    return 0;
}
