/* tormin — framing de células (tor-spec cell-packet-format) */
#ifndef TORMIN_CELL_H
#define TORMIN_CELL_H
#include <stdint.h>
#include <stddef.h>
#include "tormin/util.h"

#define TM_CELL_BODY_LEN 509
#define TM_CMD_PADDING            0
#define TM_CMD_CREATE             1
#define TM_CMD_CREATED            2
#define TM_CMD_RELAY              3
#define TM_CMD_DESTROY            4
#define TM_CMD_CREATE_FAST        5
#define TM_CMD_CREATED_FAST       6
#define TM_CMD_VERSIONS           7
#define TM_CMD_NETINFO            8
#define TM_CMD_RELAY_EARLY        9
#define TM_CMD_CREATE2           10
#define TM_CMD_CREATED2          11
#define TM_CMD_PADDING_NEGOTIATE 12
#define TM_CMD_VPADDING         128
#define TM_CMD_CERTS            129
#define TM_CMD_AUTH_CHALLENGE   130
#define TM_CMD_AUTHENTICATE     131

#define TM_IS_VARLEN(cmd) ((cmd) >= 128 || (cmd) == TM_CMD_VERSIONS)

typedef struct {
    uint32_t circid;
    uint8_t  cmd;
    tm_buf   body;      /* sem padding de corpo; sempre NUL-terminado extra */
} tm_cell;

void tm_cell_init(tm_cell *c);
void tm_cell_free(tm_cell *c);

/* Lê 1 célula do stream acumulado. Retorna 1 (consumiu), 0 (precisa mais dados), -1 erro.
 * link4: CIRCID de 4 bytes (link protocol >= 4). */
int  tm_cell_read(tm_buf *stream, int link4, tm_cell *out);

/* Serializa célula para stream. fixed: completa com zeros até 509. */
int  tm_cell_write(tm_buf *out, int link4, uint32_t circid, uint8_t cmd,
                   const void *body, size_t blen);

#endif
