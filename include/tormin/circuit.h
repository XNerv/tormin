/* tormin — circuito com camadas de cebola (lado cliente E lado relay p/ mock) */
#ifndef TORMIN_CIRCUIT_H
#define TORMIN_CIRCUIT_H
#include <stdint.h>
#include "tormin/util.h"
#include "tormin/relaymsg.h"

#define TM_MAX_HOPS 8

/* Lado cliente: N camadas. */
typedef struct tm_circuit tm_circuit;

tm_circuit *tm_circuit_new_client(void);
void        tm_circuit_free(tm_circuit *c);
int         tm_circuit_append_hop(tm_circuit *c, const uint8_t keys[92],
                                  const uint8_t id20[20]);
int         tm_circuit_nops(const tm_circuit *c);
/* Full 20-byte running digest at hop (1-based): dir 0=d_send, 1=d_recv,
 * 2=d_recv_fwd (relay side in), 3=d_bwd_send (relay side out).
 * For authenticated SENDME digests (flow-control.md#sendme-message-format). */
int         tm_circuit_digest_at(const tm_circuit *c, int hop, int dir, uint8_t out[20]);

/* Origina célula relay end-to-end: monta envelope, carimba digest para o
 * hop destino (estado de envio Df_dest), aplica camadas Kf_dest..Kf_1.
 * out: corpo de célula (509). early→cmd RELAY_EARLY (escolhido pelo chamador no cell write). */
int tm_circuit_wrap(tm_circuit *c, int dest_hop /*1-based*/,
                    uint8_t cmd, uint16_t streamid,
                    const void *data, size_t dl, tm_buf *body_out);

/* Célula relay RECEBIDA (voltante) já no plano do channel: descamada
 * Kb_1..Kb_N com verificação de digest; retorna hop de origem (1-based) e
 * corpo decodificado, ou 0 se irreconhecível, -1 erro. */
int tm_circuit_unwrap_back(tm_circuit *c, const uint8_t *body, size_t len,
                           int *from_hop, uint8_t *plain_out /*509*/);

/* ---- Lado relay (mock/integração) ----
   Uma camada: chaves do handshake com o cliente (keys[92] do ntor_server).
   Encapsula circuitos downstream via ->down. */
tm_circuit *tm_circuit_new_relay_side(const uint8_t keys[92]);
/* Descasca Kf_self: 1=desta camada reconhecida (plaintext em plain_out),
 * 0=pass-through (body alterada = camada removida), -1 erro */
int tm_circuit_relay_recv_fwd(tm_circuit *c, uint8_t *body, size_t len,
                              uint8_t *plain_out, int *recognized);
/* Camada Kb_self em célula voltante (origem self ou mais fundo).
 * originated: preenche digest com estado Db (true) antes de cifrar. */
int tm_circuit_relay_send_back(tm_circuit *c, uint8_t *body, size_t len, int originated);
/* Origina corpo de relay (EXTENDED2/DATA do relay p/ cliente) com digest Db. */
int tm_circuit_relay_stamp(tm_circuit *c, const uint8_t *body509, uint8_t *out509);

/* acesso para encaminhar células p/ circuito abaixo (mock) */
void tm_circuit_set_down(tm_circuit *c, struct tm_circuit *down);
struct tm_circuit *tm_circuit_get_down(tm_circuit *c);

#endif
