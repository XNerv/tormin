/* tormin — envelope de mensagens relay (tor-spec relay-cells) */
#ifndef TORMIN_RELAYMSG_H
#define TORMIN_RELAYMSG_H
#include <stdint.h>
#include <stddef.h>
#include "tormin/util.h"

#define TM_RELAY_HEADER_LEN 11   /* cmd|recog|strid|digest|len */
#define TM_RELAY_BODY_LEN   509

/* comandos */
#define TM_RELAY_SENDME      5   /* spec relay-cells: 5 (não 0!) */
#define TM_RELAY_BEGIN       1
#define TM_RELAY_DATA        2
#define TM_RELAY_END         3
#define TM_RELAY_CONNECTED   4
#define TM_RELAY_EXTEND      6
#define TM_RELAY_EXTENDED    7
#define TM_RELAY_TRUNCATE    8
#define TM_RELAY_TRUNCATED   9
#define TM_RELAY_DROP       10
#define TM_RELAY_RESOLVE    11
#define TM_RELAY_RESOLVED   12
#define TM_RELAY_BEGIN_DIR  13
#define TM_RELAY_EXTEND2    14
#define TM_RELAY_EXTENDED2  15

/* END reason codes (closing-streams) */
#define TM_END_OK 1

/* Monta corpo de 509 bytes com digest=0 e recognized=0. */
int tm_relay_encode(tm_buf *out, uint8_t cmd, uint16_t streamid,
                    const void *data, size_t dl);
/* Interpreta corpo de 509 (após decamada). recognized: campo !=0. */
int tm_relay_decode(const uint8_t *body, size_t len,
                    uint8_t *cmd, uint16_t *streamid,
                    const uint8_t **data, size_t *dl, int *recognized);
/* Localiza/ajusta os 4 bytes de digest no corpo de 509 (offset 5..8) */
#define TM_RELAY_DIGEST_OFF 5
#endif
