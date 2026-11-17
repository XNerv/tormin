/* tormin — canal TLS + handshake in-protocolo (negotiating-channels) */
#ifndef TORMIN_CHANNEL_H
#define TORMIN_CHANNEL_H
#include "tormin/tls.h"
#include "tormin/cell.h"
#include "tormin/net.h"

typedef struct tm_chan tm_chan;

enum {
    TM_CH_ERR = -1,
    TM_CH_TLS = 0,          /* TLS handshake */
    TM_CH_VERSIONS_WAIT,
    TM_CH_CERTS_WAIT,       /* cliente: esperando CERTS do responder */
    TM_CH_CHALLENGE_WAIT,
    TM_CH_NETINFO_WAIT,     /* responder: esperando NETINFO do initiator */
    TM_CH_OPEN
};

/* Cliente. expected_ed25519 = identidade do consenso (obrigatório p/ canais
   com relay). NULL só p/ dir authorities sem ed no contexto (não usado no MVP). */
tm_chan *tm_chan_new_client(tm_tls *tls, const uint8_t expected_ed25519[32]);
/* Responder (mock relay): certs_body = CERTS cell pronta (tipos 4 e 5). */
tm_chan *tm_chan_new_responder(tm_tls *tls, const uint8_t *certs_body, size_t certs_len);

/* Chamar quando o fd de socket estiver pronto (ou em loop com poll curto).
   Retorna tm_chan_state. */
int tm_chan_pump(tm_chan *c);
int tm_chan_state(tm_chan *c);
void tm_chan_set_peer_ipv4(tm_chan *c, uint32_t be);   /* BE */
int tm_chan_link_ver(tm_chan *c);
tm_sock tm_chan_fd(tm_chan *c);

/* Após OPEN: fila de células. */
int tm_chan_send_cell(tm_chan *c, uint32_t circid, uint8_t cmd,
                      const void *body, size_t blen);
/* 1 = célula removida p/ out; 0 = nenhuma; -1 = erro. */
int tm_chan_next_cell(tm_chan *c, tm_cell *out);

void tm_chan_free(tm_chan *c);
uint32_t tm_chan_new_circid(tm_chan *c);   /* p/ cliente: MSB=1 em link4 */
#endif
